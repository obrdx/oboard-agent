package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/minibox"
)

func TestValidateMeshProbeOutbound(t *testing.T) {
	prefix, err := parseAllowedMeshPrefix("100.96.0.0/12")
	if err != nil {
		t.Fatalf("parseAllowedMeshPrefix: %v", err)
	}

	valid := map[string]any{
		"type":               "shadowsocks",
		"tag":                "mesh-probe",
		"server":             "100.96.1.25",
		"server_port":        float64(34001),
		"method":             "2022-blake3-aes-128-gcm",
		"password":           "secret",
		"inet4_bind_address": "100.96.1.10",
		"bind_interface":     "CloudflareWARP",
	}
	if err := validateMeshProbeOutbound(valid, prefix); err != nil {
		t.Fatalf("expected valid mesh probe outbound, got: %v", err)
	}

	cases := []struct {
		name string
		mut  func(map[string]any)
	}{
		{"outside cidr", func(m map[string]any) { m["server"] = "1.1.1.1" }},
		{"loopback", func(m map[string]any) { m["server"] = "127.0.0.1" }},
		{"hostname rejected", func(m map[string]any) { m["server"] = "peer.example.com" }},
		{"wrong tag", func(m map[string]any) { m["tag"] = "external-probe" }},
		{"unsupported type", func(m map[string]any) { m["type"] = "direct" }},
		{"detour rejected", func(m map[string]any) { m["detour"] = "other" }},
		{"bind outside cidr", func(m map[string]any) { m["inet4_bind_address"] = "10.0.0.1" }},
		{"bad interface", func(m map[string]any) { m["bind_interface"] = "eth0; rm -rf /" }},
		{"file ref rejected", func(m map[string]any) { m["tls"] = map[string]any{"certificate_path": "/etc/passwd"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clone := map[string]any{}
			raw, _ := json.Marshal(valid)
			_ = json.Unmarshal(raw, &clone)
			tc.mut(clone)
			if err := validateMeshProbeOutbound(clone, prefix); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestMeshOutboundProbeHandlerRejectsBadCIDR(t *testing.T) {
	handler := newMeshOutboundProbeHandler(minibox.NewRuntimeClock())
	body, _ := json.Marshal(meshOutboundProbeRequest{
		MeshCIDR: "0.0.0.0/0",
		Outbound: map[string]any{"type": "shadowsocks", "tag": "mesh-probe", "server": "100.96.0.2", "server_port": 30001},
	})
	req := httptest.NewRequest(http.MethodPost, "/outbounds/mesh-probe", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 0.0.0.0/0, got %d", rec.Code)
	}
}

func TestFormatMeshProbeErrorRedactsSecretsAndTruncatesUTF8(t *testing.T) {
	err := formatMeshProbeError(errors.New("dial failed password=supersecret authorization=Bearer tok12345 https://alice:topsecret@100.96.1.2:443/p"))
	got := err.Error()
	for _, secret := range []string{"supersecret", "tok12345", "topsecret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("mesh probe error leaked %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, "[redacted]") {
		t.Fatalf("expected redaction marker in %q", got)
	}

	longUTF8 := strings.Repeat("错", 80)
	truncated := formatMeshProbeError(errors.New(longUTF8)).Error()
	if !utf8.ValidString(truncated) {
		t.Fatalf("truncated error is not valid UTF-8: %q", truncated)
	}
}
