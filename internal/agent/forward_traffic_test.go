package agent

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OboardProject/oboard-agent/internal/agentlink"
	"github.com/OboardProject/oboard-agent/internal/model"
)

type fakeForwardTrafficBackend struct {
	mu       sync.Mutex
	present  bool
	syncs    int
	clears   int
	rules    []forwardTrafficRule
	counters map[int64]forwardTrafficCounter
}

func (f *fakeForwardTrafficBackend) Name() string { return "fake" }

func (f *fakeForwardTrafficBackend) Sync(rules []forwardTrafficRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncs++
	f.present = true
	f.rules = append([]forwardTrafficRule(nil), rules...)
	f.counters = make(map[int64]forwardTrafficCounter, len(rules))
	for _, rule := range rules {
		f.counters[rule.ID] = forwardTrafficCounter{}
	}
	return nil
}

func (f *fakeForwardTrafficBackend) Read() (map[int64]forwardTrafficCounter, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.present {
		return nil, false, nil
	}
	out := make(map[int64]forwardTrafficCounter, len(f.counters))
	for k, v := range f.counters {
		out[k] = v
	}
	return out, true, nil
}

func (f *fakeForwardTrafficBackend) Clear() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clears++
	f.present = false
	f.rules = nil
	f.counters = nil
	return nil
}

func (f *fakeForwardTrafficBackend) setCounter(id, up, down int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counters == nil {
		f.counters = map[int64]forwardTrafficCounter{}
	}
	f.counters[id] = forwardTrafficCounter{Upload: up, Download: down}
}

func (f *fakeForwardTrafficBackend) wipeExternal() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.present = false
	f.counters = nil
}

func TestRenderNFTForwardTrafficScript(t *testing.T) {
	rules := []forwardTrafficRule{
		{ID: 1, ListenIP: "0.0.0.0", ListenPort: 10000, Protocol: model.ForwardProtocolTCP},
		{ID: 2, ListenIP: "::", ListenPort: 10001, Protocol: model.ForwardProtocolTCPUDP},
		{ID: 3, ListenIP: "203.0.113.10", ListenPort: 10002, Protocol: model.ForwardProtocolUDP},
		{ID: 4, ListenIP: "2001:db8::1", ListenPort: 10003, Protocol: model.ForwardProtocolTCP},
		{ID: 5, ListenIP: "127.0.0.1", ListenPort: 10004, Protocol: model.ForwardProtocolTCP},
	}
	script := renderNFTForwardTrafficScript(forwardTrafficNFTTableHidden, rules)
	wants := []string{
		"table inet net_fwd_acct {",
		`iifname != "lo" meta nfproto ipv4 tcp dport 10000 counter comment "pf:1:up"`,
		`oifname != "lo" meta nfproto ipv4 tcp sport 10000 counter comment "pf:1:down"`,
		`iifname != "lo" tcp dport 10001 counter comment "pf:2:up"`,
		`iifname != "lo" udp dport 10001 counter comment "pf:2:up"`,
		`iifname != "lo" ip daddr 203.0.113.10 udp dport 10002 counter comment "pf:3:up"`,
		`oifname != "lo" ip saddr 203.0.113.10 udp sport 10002 counter comment "pf:3:down"`,
		`iifname != "lo" ip6 daddr 2001:db8::1 tcp dport 10003 counter comment "pf:4:up"`,
		`oifname != "lo" ip6 saddr 2001:db8::1 tcp sport 10003 counter comment "pf:4:down"`,
		`    ip daddr 127.0.0.1 tcp dport 10004 counter comment "pf:5:up"`,
	}
	for _, want := range wants {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, `iifname != "lo" ip daddr 127.0.0.1`) {
		t.Fatalf("loopback listener should not exclude lo:\n%s", script)
	}
}

func TestParseNFTJSONAndTextAndIPTablesCounters(t *testing.T) {
	jsonSample := `{
		"nftables": [
			{"metainfo": {"version": "1.0.9"}},
			{"rule": {"comment": "pf:11:up", "expr": [{"counter": {"packets": 10, "bytes": 1200}}]}},
			{"rule": {"comment": "pf:11:up", "expr": [{"counter": {"packets": 5, "bytes": 800}}]}},
			{"rule": {"comment": "pf:11:down", "expr": [{"counter": {"packets": 20, "bytes": 4500}}]}},
			{"rule": {"comment": "pf:-42:up", "expr": [{"counter": {"packets": 1, "bytes": 300}}]}}
		]
	}`
	gotJSON, err := parseNFTJSONCounters([]byte(jsonSample))
	if err != nil {
		t.Fatal(err)
	}
	if gotJSON[11] != (forwardTrafficCounter{Upload: 2000, Download: 4500}) {
		t.Fatalf("json[11] = %+v, want {2000 4500}", gotJSON[11])
	}
	if gotJSON[-42] != (forwardTrafficCounter{Upload: 300, Download: 0}) {
		t.Fatalf("json[-42] = %+v, want {300 0}", gotJSON[-42])
	}

	textSample := `table inet oboard_fwd_traffic {
		chain input {
			iifname != "lo" tcp dport 10000 counter packets 10 bytes 1200 comment "pf:11:up"
			iifname != "lo" udp dport 10000 counter packets 5 bytes 800 comment "pf:11:up"
		}
		chain output {
			oifname != "lo" tcp sport 10000 counter packets 20 bytes 4500 comment "pf:11:down"
		}
	}`
	gotText := parseNFTTextCounters(textSample)
	if gotText[11] != (forwardTrafficCounter{Upload: 2000, Download: 4500}) {
		t.Fatalf("text[11] = %+v, want {2000 4500}", gotText[11])
	}

	iptSample := `Chain OBOARD_FWD_IN (1 references)
    pkts      bytes target     prot opt in     out     source               destination
      12     1500            tcp  --  !lo    *       0.0.0.0/0            0.0.0.0/0            tcp dpt:10000 /* pf:11:up */
       3      500            udp  --  !lo    *       0.0.0.0/0            0.0.0.0/0            udp dpt:10000 /* pf:11:up */
      40     9000            tcp  --  *      !lo     0.0.0.0/0            0.0.0.0/0            tcp spt:10000 /* pf:11:down */`
	gotIPT := parseIPTablesCounters(iptSample)
	if gotIPT[11] != (forwardTrafficCounter{Upload: 2000, Download: 9000}) {
		t.Fatalf("ipt[11] = %+v, want {2000 9000}", gotIPT[11])
	}
}

func TestForwardTrafficSampleFlushAndPreRebuildPreservation(t *testing.T) {
	var mu sync.Mutex
	var received []model.PortForwardTrafficReport
	failNext := true
	addr, pin := agentLinkFixture(t, func(conn net.Conn) {
		_, _, err := readAgentLinkFixture(conn)
		if err != nil {
			return
		}
		if err := writeAgentLinkFixture(conn, 3, nil); err != nil {
			return
		}
		_, data, err := readAgentLinkFixture(conn)
		if err != nil {
			return
		}
		var req agentlink.RequestFrame
		if err := json.Unmarshal(data, &req); err != nil {
			t.Errorf("decode request frame: %v", err)
			return
		}
		if req.Path != "/api/v1/agent/port-forward-traffic" {
			t.Errorf("unexpected path %s", req.Path)
			_ = writeAgentLinkFixture(conn, 6, agentlink.ResponseFrame{ID: req.ID, Status: 404})
			return
		}
		mu.Lock()
		if failNext {
			failNext = false
			mu.Unlock()
			_ = writeAgentLinkFixture(conn, 6, agentlink.ResponseFrame{ID: req.ID, Status: 500})
			return
		}
		var report model.PortForwardTrafficReport
		if err := json.Unmarshal(req.Body, &report); err != nil {
			mu.Unlock()
			t.Errorf("decode report: %v", err)
			_ = writeAgentLinkFixture(conn, 6, agentlink.ResponseFrame{ID: req.ID, Status: 400})
			return
		}
		received = append(received, report)
		mu.Unlock()
		respBody, _ := json.Marshal(model.PortForwardTrafficReportResponse{OK: true, ReportID: report.ReportID, Applied: true})
		_ = writeAgentLinkFixture(conn, 6, agentlink.ResponseFrame{ID: req.ID, Status: 200, Body: respBody})
	})

	stateDir := t.TempDir()
	runner := New(Config{
		ServerID:             1,
		AgentID:              "agent-1",
		AgentToken:           "tok-1",
		ControllerAddr:       addr,
		ControllerCertSHA256: pin,
		StateDir:             stateDir,
	})
	backend := &fakeForwardTrafficBackend{}
	runner.forwardTrafficBackendOverride = backend

	ruleA := forwardRule{PortForward: model.PortForward{ID: 10, ListenIP: "0.0.0.0", ListenPort: 10000, Protocol: model.ForwardProtocolTCP}}
	runner.syncForwardTrafficAccounting([]forwardRule{ruleA})
	if backend.syncs != 1 {
		t.Fatalf("syncs = %d, want 1", backend.syncs)
	}
	// Calling sync again with identical accounting rule must NOT reset counters.
	runner.syncForwardTrafficAccounting([]forwardRule{ruleA})
	if backend.syncs != 1 {
		t.Fatalf("unchanged rules caused extra sync: syncs = %d", backend.syncs)
	}

	// Accumulate bytes and sample while Controller returns 503.
	backend.setCounter(10, 1000, 2500)
	if err := runner.sampleAndFlushForwardTraffic(context.Background()); err == nil {
		t.Fatal("expected first flush to fail with 503")
	}

	// Accumulate more bytes right before a rule rebuild; rebuild must capture the delta before clearing.
	backend.setCounter(10, 1600, 3000)
	ruleB := forwardRule{PortForward: model.PortForward{ID: 11, ListenIP: "::", ListenPort: 10001, Protocol: model.ForwardProtocolTCPUDP}}
	runner.syncForwardTrafficAccounting([]forwardRule{ruleA, ruleB})
	if backend.syncs != 2 {
		t.Fatalf("expected rebuild sync, got %d", backend.syncs)
	}

	// New traffic after rebuild (counters started from 0).
	backend.setCounter(10, 400, 500)
	backend.setCounter(11, 700, 900)
	if err := runner.sampleAndFlushForwardTraffic(context.Background()); err != nil {
		t.Fatalf("flush failed: %v", err)
	}

	// External firewall flush must be auto-repaired on the next sample without crashing.
	backend.wipeExternal()
	if err := runner.sampleAndFlushForwardTraffic(context.Background()); err != nil {
		t.Fatalf("external wipe recovery failed: %v", err)
	}
	if backend.syncs != 3 {
		t.Fatalf("expected external wipe to trigger resync, syncs = %d", backend.syncs)
	}

	// Sum all delivered deltas: rule 10 = (1000+600+400=2000 up, 2500+500+500=3500 down), rule 11 = (700 up, 900 down).
	totals := map[int64]forwardTrafficCounter{}
	mu.Lock()
	for _, rep := range received {
		for _, item := range rep.Items {
			cur := totals[item.PortForwardID]
			cur.Upload += item.UploadBytes
			cur.Download += item.DownloadBytes
			totals[item.PortForwardID] = cur
		}
	}
	mu.Unlock()
	if totals[10] != (forwardTrafficCounter{Upload: 2000, Download: 3500}) {
		t.Fatalf("rule 10 totals = %+v, want {2000 3500}", totals[10])
	}
	if totals[11] != (forwardTrafficCounter{Upload: 700, Download: 900}) {
		t.Fatalf("rule 11 totals = %+v, want {700 900}", totals[11])
	}
}

func TestCoalescePendingForwardTrafficPreservesBytes(t *testing.T) {
	pending := make([]model.PortForwardTrafficReport, 0, 5)
	base := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		pending = append(pending, model.PortForwardTrafficReport{
			ReportID:  "r" + string(rune('a'+i)),
			SampledAt: base.Add(time.Duration(i) * time.Minute),
			Items:     []model.PortForwardTrafficReportItem{{PortForwardID: 7, UploadBytes: 100, DownloadBytes: 200}},
		})
	}
	coalescePendingForwardTraffic(&pending, 3)
	if len(pending) != 3 {
		t.Fatalf("len(pending) = %d, want 3", len(pending))
	}
	var up, down int64
	for _, rep := range pending {
		for _, item := range rep.Items {
			up += item.UploadBytes
			down += item.DownloadBytes
		}
	}
	if up != 500 || down != 1000 {
		t.Fatalf("coalesced totals = (%d, %d), want (500, 1000)", up, down)
	}
}
