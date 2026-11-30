package netdiag

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"testing"

	"github.com/OboardProject/oboard-agent/internal/model"
)

func batchPayload(mode string, targets ...model.NetworkPingBatchTarget) model.NetworkPingBatchTaskPayload {
	envelope := envelope()
	envelope.Origin = model.NetworkDiagnosticOriginMonitor
	return model.NetworkPingBatchTaskPayload{NetworkDiagnosticEnvelope: envelope, Mode: mode, IPFamily: "auto", Count: 2, IntervalMS: 200, TimeoutMS: 200, Targets: targets}
}

func TestPingBatchICMPReportsEachTargetIndependently(t *testing.T) {
	open := func(bool) (probeTransport, error) { return &fakeTransport{target: publicV4}, nil }
	payload := batchPayload(model.PingBatchModeICMP,
		model.NetworkPingBatchTarget{ID: "a", Target: "8.8.8.8"},
		model.NetworkPingBatchTarget{ID: "private", Target: "192.168.1.1"},
		model.NetworkPingBatchTarget{ID: "missing", Target: "missing.example"},
	)
	result, err := PingBatch(context.Background(), fakeResolver{}, open, nil, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 3 || result.Items[0].ID != "a" || result.Items[0].Received != 2 || result.Items[0].Code != "" {
		t.Fatalf("unexpected first item %+v", result.Items)
	}
	if result.Items[1].Code != model.NetworkDiagnosticCodeTargetNotAllowed || result.Items[2].Code != model.NetworkDiagnosticCodeResolveFailed {
		t.Fatalf("per-target failures must stay per target: %+v", result.Items)
	}
}

func TestPingBatchTCPMeasuresConnect(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	dialer := &fakeDialer{target: listener.Addr().String()}
	resolver := fakeResolver{"node.example": {netip.MustParseAddr("8.8.4.4")}}
	result, err := PingBatch(context.Background(), resolver, nil, dialer, batchPayload(model.PingBatchModeTCP, model.NetworkPingBatchTarget{ID: "s1", Target: "node.example", Port: 443}))
	if err != nil {
		t.Fatal(err)
	}
	item := result.Items[0]
	if item.Sent != 2 || item.Received != 2 || item.ResolvedIP != "8.8.4.4" || dialer.address != net.JoinHostPort("8.8.4.4", strconv.Itoa(443)) {
		t.Fatalf("unexpected tcp item %+v (dialed %s)", item, dialer.address)
	}
}

func TestValidatePingBatchBounds(t *testing.T) {
	base := batchPayload(model.PingBatchModeICMP, model.NetworkPingBatchTarget{ID: "a", Target: "8.8.8.8"})
	cases := map[string]func(*model.NetworkPingBatchTaskPayload){
		"duplicate id":  func(p *model.NetworkPingBatchTaskPayload) { p.Targets = append(p.Targets, p.Targets[0]) },
		"icmp port":     func(p *model.NetworkPingBatchTaskPayload) { p.Targets[0].Port = 80 },
		"tcp no port":   func(p *model.NetworkPingBatchTaskPayload) { p.Mode = model.PingBatchModeTCP },
		"count":         func(p *model.NetworkPingBatchTaskPayload) { p.Count = model.PingBatchMaxCount + 1 },
		"empty targets": func(p *model.NetworkPingBatchTaskPayload) { p.Targets = nil },
		"time budget": func(p *model.NetworkPingBatchTaskPayload) {
			p.Count, p.TimeoutMS, p.IntervalMS = 5, 5000, 2000
			for i := 0; i < 16; i++ {
				p.Targets = append(p.Targets, model.NetworkPingBatchTarget{ID: "t" + strconv.Itoa(i), Target: "8.8.8.8"})
			}
		},
	}
	for name, mutate := range cases {
		payload := base
		payload.Targets = append([]model.NetworkPingBatchTarget(nil), base.Targets...)
		mutate(&payload)
		if CodeOf(ValidatePingBatch(payload)) != model.NetworkDiagnosticCodeInvalidInput {
			t.Fatalf("%s must be invalid", name)
		}
	}
	if err := ValidatePingBatch(base); err != nil {
		t.Fatal(err)
	}
}

func TestPingBatchDetectsLocallyAnsweredICMP(t *testing.T) {
	payload := batchPayload(model.PingBatchModeICMP, model.NetworkPingBatchTarget{ID: "a", Target: "8.8.8.8"})
	payload.DetectInterception = true
	router := netip.MustParseAddr("100.64.0.1")
	real := func(bool) (probeTransport, error) {
		return &fakeTransport{target: publicV4, path: []netip.Addr{router}}, nil
	}
	result, err := PingBatch(context.Background(), fakeResolver{}, real, nil, payload)
	if err != nil || result.Items[0].Intercepted || result.Items[0].Received == 0 {
		t.Fatalf("a target behind a real first hop must not be intercepted: %+v err=%v", result.Items, err)
	}
	local := func(bool) (probeTransport, error) { return &fakeTransport{target: publicV4}, nil }
	result, err = PingBatch(context.Background(), fakeResolver{}, local, nil, payload)
	if err != nil || !result.Items[0].Intercepted {
		t.Fatalf("an echo reply at TTL 1 must mark interception: %+v err=%v", result.Items, err)
	}
}

type portDialer struct {
	open   map[string]bool
	target string
}

func (d *portDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	_, port, _ := net.SplitHostPort(address)
	if !d.open[port] {
		return nil, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, d.target)
}

func TestPingBatchDetectsAnyPortTCPProxy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	resolver := fakeResolver{"node.example": {netip.MustParseAddr("8.8.4.4")}}
	payload := batchPayload(model.PingBatchModeTCP, model.NetworkPingBatchTarget{ID: "s1", Target: "node.example", Port: 443})
	payload.DetectInterception, payload.CanaryPort = true, 51234
	honest := &portDialer{open: map[string]bool{"443": true}, target: listener.Addr().String()}
	result, err := PingBatch(context.Background(), resolver, nil, honest, payload)
	if err != nil || result.Items[0].Intercepted || result.Items[0].Received != 2 {
		t.Fatalf("a host refusing the canary port is genuine: %+v err=%v", result.Items, err)
	}
	proxy := &portDialer{open: map[string]bool{"443": true, "51234": true}, target: listener.Addr().String()}
	result, err = PingBatch(context.Background(), resolver, nil, proxy, payload)
	if err != nil || !result.Items[0].Intercepted {
		t.Fatalf("accepting the canary port must mark interception: %+v err=%v", result.Items, err)
	}
	payload.Targets[0].Port = 51234
	if CodeOf(ValidatePingBatch(payload)) != model.NetworkDiagnosticCodeInvalidInput {
		t.Fatal("canary port equal to a target port must be rejected")
	}
}
