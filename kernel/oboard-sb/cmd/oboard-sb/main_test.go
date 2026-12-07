package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/minibox"
)

func TestValidateLocalAPIListen(t *testing.T) {
	for _, address := range []string{"unix:/run/oboard-sb.sock", "127.0.0.1:9090", "[::1]:9090", "localhost:9090"} {
		if err := validateLocalAPIListen(address); err != nil {
			t.Fatalf("%s should be accepted: %v", address, err)
		}
	}
	for _, address := range []string{"unix:", ":9090", "0.0.0.0:9090", "[::]:9090", "192.0.2.1:9090", "invalid"} {
		if err := validateLocalAPIListen(address); err == nil {
			t.Fatalf("%s should be rejected", address)
		}
	}
}

func TestClockConfigHandlerIsUnixOnly(t *testing.T) {
	clock := minibox.NewRuntimeClock()
	tcpMux := http.NewServeMux()
	registerClockConfigHandler(tcpMux, "127.0.0.1:9090", clock)
	tcpResponse := httptest.NewRecorder()
	tcpMux.ServeHTTP(tcpResponse, httptest.NewRequest(http.MethodPost, "/clock/config", bytes.NewBufferString(`{"enabled":false}`)))
	if tcpResponse.Code != http.StatusNotFound {
		t.Fatalf("TCP clock config status = %d, want 404", tcpResponse.Code)
	}

	unixMux := http.NewServeMux()
	registerClockConfigHandler(unixMux, "unix:/run/oboard-sb.sock", clock)
	reference := time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/clock/config", bytes.NewBufferString(`{"enabled":true,"reference_time":"`+reference+`","source":"test"}`))
	unixMux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !clock.Snapshot().Enabled || clock.Snapshot().Source != "test" {
		t.Fatalf("Unix clock config status=%d state=%#v body=%s", response.Code, clock.Snapshot(), response.Body.String())
	}

	methodResponse := httptest.NewRecorder()
	unixMux.ServeHTTP(methodResponse, httptest.NewRequest(http.MethodGet, "/clock/config", nil))
	if methodResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("clock config GET status = %d", methodResponse.Code)
	}
}

func TestRuntimeStatusWithholdsDigestUntilStarted(t *testing.T) {
	state := runtimeConfigState{OperationalDigest: "loaded-digest", StartedAt: time.Now().UTC(), Generation: 1, Started: new(atomic.Bool)}
	mux := http.NewServeMux()
	registerRuntimeStatusHandler(mux, state)
	read := func() (int, map[string]any) {
		t.Helper()
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/runtime/status", nil))
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode status: %v body=%s", err, response.Body.String())
		}
		return response.Code, body
	}

	code, body := read()
	if code != http.StatusServiceUnavailable || body["state"] != "starting" {
		t.Fatalf("starting status=%d body=%v", code, body)
	}
	if _, ok := body["operational_config_sha256"]; ok {
		t.Fatalf("starting kernel reported a configuration digest: %v", body)
	}
	if _, ok := body["runtime_security"]; !ok {
		t.Fatalf("starting kernel omitted its runtime security profile: %v", body)
	}

	state.Started.Store(true)
	code, body = read()
	if code != http.StatusOK || body["state"] != "running" || body["operational_config_sha256"] != "loaded-digest" {
		t.Fatalf("started status=%d body=%v", code, body)
	}
}

func TestOProtoStatsHandlerAndCapabilities(t *testing.T) {
	hasRuntimeUsersOProto, hasOProtoStats := false, false
	for _, cap := range kernelCapabilities {
		switch cap {
		case "runtime_users:oproto":
			hasRuntimeUsersOProto = true
		case "oproto_stats_v1":
			hasOProtoStats = true
		}
	}
	if !hasRuntimeUsersOProto || !hasOProtoStats {
		t.Fatalf("missing OProto kernel capabilities: runtime_users=%v stats=%v", hasRuntimeUsersOProto, hasOProtoStats)
	}

	tcpMux := http.NewServeMux()
	registerOProtoStatsHandler(tcpMux, "127.0.0.1:9090", nil)
	tcpResp := httptest.NewRecorder()
	tcpMux.ServeHTTP(tcpResp, httptest.NewRequest(http.MethodGet, "/oproto/stats", nil))
	if tcpResp.Code != http.StatusNotFound {
		t.Fatalf("TCP /oproto/stats status = %d, want 404", tcpResp.Code)
	}

	unixMux := http.NewServeMux()
	registerOProtoStatsHandler(unixMux, "unix:/run/oboard-sb.sock", nil)
	postResp := httptest.NewRecorder()
	unixMux.ServeHTTP(postResp, httptest.NewRequest(http.MethodPost, "/oproto/stats", nil))
	if postResp.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /oproto/stats status = %d, want 405", postResp.Code)
	}

	getResp := httptest.NewRecorder()
	unixMux.ServeHTTP(getResp, httptest.NewRequest(http.MethodGet, "/oproto/stats", nil))
	if getResp.Code != http.StatusOK {
		t.Fatalf("GET /oproto/stats status = %d, want 200", getResp.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(getResp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /oproto/stats: %v body=%s", err, getResp.Body.String())
	}
}

func TestAgentOnlyHandlersAreUnixOnly(t *testing.T) {
	tracker := minibox.NewRateLimitTracker(minibox.RuntimeMetadata{})
	clock := minibox.NewRuntimeClock()
	started := new(atomic.Bool)
	started.Store(true)
	state := runtimeConfigState{OperationalDigest: "digest", StartedAt: time.Now().UTC(), Generation: 1, Started: started}

	tcpMux := buildLocalAPIMux("127.0.0.1:9090", nil, tracker, nil, clock, minibox.RuntimeTuning{}, nil, nil, state)
	unixMux := buildLocalAPIMux("unix:/run/oboard-sb.sock", nil, tracker, nil, clock, minibox.RuntimeTuning{}, nil, nil, state)

	for _, path := range []string{"/health", "/version", "/resources", "/runtime/status"} {
		rec := httptest.NewRecorder()
		tcpMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("TCP %s status = %d, want 200", path, rec.Code)
		}
	}

	agentOnly := []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/outbounds/egress-ip", `{"outbound_tag":"direct"}`, http.StatusBadRequest},
		{http.MethodGet, "/traffic/snapshot", "", http.StatusOK},
		{http.MethodPost, "/connections/drain", "", http.StatusOK},
		{http.MethodPost, "/connections/presence/drain", "", http.StatusOK},
		{http.MethodPost, "/connections/config", `{"enabled":false}`, http.StatusOK},
		{http.MethodPost, "/traffic/policy", `{"policies":{}}`, http.StatusOK},
	}
	for _, tc := range agentOnly {
		tcpRec := httptest.NewRecorder()
		tcpMux.ServeHTTP(tcpRec, httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body)))
		if tcpRec.Code != http.StatusNotFound {
			t.Fatalf("TCP %s %s status = %d, want 404", tc.method, tc.path, tcpRec.Code)
		}
		unixRec := httptest.NewRecorder()
		unixMux.ServeHTTP(unixRec, httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body)))
		if unixRec.Code != tc.want {
			t.Fatalf("Unix %s %s status = %d, want %d body=%s", tc.method, tc.path, unixRec.Code, tc.want, unixRec.Body.String())
		}
	}
}
