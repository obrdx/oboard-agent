package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/minibox"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testOutboundEgressDialer struct{ calls atomic.Int32 }

func (d *testOutboundEgressDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.calls.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

func (d *testOutboundEgressDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unused")
}

func TestProbeOutboundEgressIPUsesSelectedDialerAndFallsBack(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("8.8.8.8\n"))
	}))
	defer server.Close()
	dialer := &testOutboundEgressDialer{}
	got, err := probeOutboundEgressIP(context.Background(), dialer, []string{server.URL + "/first", server.URL + "/second"})
	if err != nil || got != "8.8.8.8" {
		t.Fatalf("fallback result = %q, %v", got, err)
	}
	if dialer.calls.Load() == 0 {
		t.Fatal("selected outbound dialer was not used")
	}
}

func TestProbeOutboundEgressIPRejectsRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ip", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("8.8.8.8"))
	}))
	defer server.Close()
	if got, err := probeOutboundEgressIP(context.Background(), &testOutboundEgressDialer{}, []string{server.URL + "/redirect"}); err == nil {
		t.Fatalf("redirect returned %q without an error", got)
	}
}

func TestProbeOutboundEgressIPRejectsOversizedAndNonPublicResponses(t *testing.T) {
	for name, body := range map[string]string{
		"oversized":     strings.Repeat("1", 257),
		"invalid":       "not-an-ip",
		"private":       "10.0.0.1",
		"shared":        "100.64.0.1",
		"benchmark":     "198.18.0.1",
		"documentation": "192.0.2.1",
		"ipv6-doc":      "2001:db8::1",
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer server.Close()
			if got, err := probeOutboundEgressIP(context.Background(), &testOutboundEgressDialer{}, []string{server.URL}); err == nil {
				t.Fatalf("response %q returned %q without an error", body, got)
			}
		})
	}
}

func TestOutboundEgressHandlerAllowsOnlyPathStepTags(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("8.8.8.8")) }))
	defer server.Close()
	dialer := &testOutboundEgressDialer{}
	lookups := 0
	handler := newOutboundEgressHandler(func(tag string) (N.Dialer, bool) {
		lookups++
		return dialer, tag == "path-12-step-3"
	}, []string{server.URL})

	bad := httptest.NewRecorder()
	handler.ServeHTTP(bad, httptest.NewRequest(http.MethodPost, "/outbounds/egress-ip", strings.NewReader(`{"outbound_tag":"direct"}`)))
	if bad.Code != http.StatusBadRequest || lookups != 0 {
		t.Fatalf("unprobeable tag response = %d, lookups = %d", bad.Code, lookups)
	}
	good := httptest.NewRecorder()
	handler.ServeHTTP(good, httptest.NewRequest(http.MethodPost, "/outbounds/egress-ip", strings.NewReader(`{"outbound_tag":"path-12-step-3"}`)))
	if good.Code != http.StatusOK || !strings.Contains(good.Body.String(), "8.8.8.8") || lookups != 1 {
		t.Fatalf("path tag response = %d %s, lookups = %d", good.Code, good.Body.String(), lookups)
	}
}

func TestProbeStandaloneOutboundHandlesNilClock(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("8.8.8.8"))
	}))
	defer source.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		upstream, err := net.DialTimeout("tcp", r.Host, time.Second)
		if err != nil {
			http.Error(w, "upstream failed", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		client, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = rw.Flush()
		done := make(chan struct{})
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := rw.Read(buf)
				if n > 0 {
					_, _ = upstream.Write(buf[:n])
				}
				if err != nil {
					break
				}
			}
			close(done)
		}()
		buf := make([]byte, 4096)
		for {
			n, err := upstream.Read(buf)
			if n > 0 {
				_, _ = client.Write(buf[:n])
			}
			if err != nil {
				break
			}
		}
		_ = client.Close()
		_ = upstream.Close()
		<-done
	}))
	defer proxy.Close()

	host, portText, _ := net.SplitHostPort(strings.TrimPrefix(proxy.URL, "http://"))
	port, _ := strconv.Atoi(portText)
	outbound := map[string]any{"type": "http", "tag": "external-probe", "server": host, "server_port": port}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ip, err := probeStandaloneOutbound(ctx, outbound, []string{source.URL}, nil)
	if err != nil || ip != "8.8.8.8" {
		t.Fatalf("nil clock standalone probe = %q, %v", ip, err)
	}
}

func TestOutboundEgressHandlerUsesLogicalClock(t *testing.T) {
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("8.8.8.8"))
	}))
	defer tlsServer.Close()

	var called atomic.Bool
	clock := minibox.NewRuntimeClock()
	if err := clock.Configure(minibox.RuntimeClockConfig{
		Enabled:       true,
		ReferenceTime: time.Now().UTC().Add(20 * 365 * 24 * time.Hour),
		Source:        "test",
	}); err != nil {
		t.Fatalf("configure runtime clock: %v", err)
	}
	nowFunc := func() time.Time {
		called.Store(true)
		return clock.Now()
	}
	_, err := probeOutboundEgressIP(context.Background(), &testOutboundEgressDialer{}, []string{tlsServer.URL}, nowFunc)
	if err == nil {
		t.Fatal("expected TLS verification error against self-signed/future server")
	}
	if !called.Load() {
		t.Fatal("expected TLSClientConfig.Time to invoke provided logical clock")
	}

	plainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("8.8.8.8"))
	}))
	defer plainServer.Close()
	handler := newOutboundEgressHandler(func(tag string) (N.Dialer, bool) {
		return &testOutboundEgressDialer{}, tag == "path-1-step-1"
	}, []string{plainServer.URL}, clock)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/outbounds/egress-ip", strings.NewReader(`{"outbound_tag":"path-1-step-1"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "8.8.8.8") {
		t.Fatalf("egress handler with clock status=%d body=%s", rec.Code, rec.Body.String())
	}
}
