package agent

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestLinuxConnectionCountsSockstat(t *testing.T) {
	procNet := t.TempDir()
	sockstat := "sockets: used 412\nTCP: inuse 18 orphan 0 tw 3 alloc 24 mem 4\nUDP: inuse 6 mem 2\n"
	sockstat6 := "TCP6: inuse 9\nUDP6: inuse 4\n"
	if err := os.WriteFile(filepath.Join(procNet, "sockstat"), []byte(sockstat), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procNet, "sockstat6"), []byte(sockstat6), 0o600); err != nil {
		t.Fatal(err)
	}
	// Even if /proc/net/tcp exists with stale data, sockstat fast path wins.
	if err := os.WriteFile(filepath.Join(procNet, "tcp"), []byte("header\n1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tcp, udp := linuxConnectionCounts(procNet)
	if tcp != 27 || udp != 10 {
		t.Fatalf("sockstat counts = tcp:%d udp:%d, want tcp:27 udp:10", tcp, udp)
	}
}

func TestICMPErrorMatchesProbe(t *testing.T) {
	target4 := netip.MustParseAddr("1.1.1.1")
	other4 := netip.MustParseAddr("8.8.8.8")
	const probeID = 0x1234
	const probeSeq = 0x0042

	buildQuotedV4 := func(proto byte, dst netip.Addr, icmpType byte, id, seq uint16) []byte {
		pkt := make([]byte, 28)
		pkt[0] = (4 << 4) | 5 // IPv4, IHL=20
		pkt[9] = proto
		d := dst.As4()
		copy(pkt[16:20], d[:])
		pkt[20] = icmpType
		binary.BigEndian.PutUint16(pkt[24:26], id)
		binary.BigEndian.PutUint16(pkt[26:28], seq)
		return pkt
	}

	matchingV4 := &icmp.Message{
		Type: ipv4.ICMPTypeDestinationUnreachable,
		Body: &icmp.DstUnreach{Data: buildQuotedV4(1, target4, 8, probeID, probeSeq)},
	}
	if !icmpErrorMatchesProbe(matchingV4, target4, probeID, probeSeq, false) {
		t.Fatal("expected matching IPv4 DstUnreach to match probe")
	}

	unrelatedUDP := &icmp.Message{
		Type: ipv4.ICMPTypeDestinationUnreachable,
		Body: &icmp.DstUnreach{Data: buildQuotedV4(17, target4, 8, probeID, probeSeq)},
	}
	if icmpErrorMatchesProbe(unrelatedUDP, target4, probeID, probeSeq, false) {
		t.Fatal("unrelated UDP DstUnreach must not abort ICMP probe")
	}

	wrongTarget := &icmp.Message{
		Type: ipv4.ICMPTypeTimeExceeded,
		Body: &icmp.TimeExceeded{Data: buildQuotedV4(1, other4, 8, probeID, probeSeq)},
	}
	if icmpErrorMatchesProbe(wrongTarget, target4, probeID, probeSeq, false) {
		t.Fatal("TimeExceeded for different destination IP must not abort probe")
	}

	wrongSeq := &icmp.Message{
		Type: ipv4.ICMPTypeTimeExceeded,
		Body: &icmp.TimeExceeded{Data: buildQuotedV4(1, target4, 8, probeID, probeSeq+1)},
	}
	if icmpErrorMatchesProbe(wrongSeq, target4, probeID, probeSeq, false) {
		t.Fatal("TimeExceeded for different sequence must not abort probe")
	}

	target6 := netip.MustParseAddr("2606:4700:4700::1111")
	pkt6 := make([]byte, 48)
	pkt6[0] = 6 << 4
	pkt6[6] = 58
	d6 := target6.As16()
	copy(pkt6[24:40], d6[:])
	pkt6[40] = 128
	binary.BigEndian.PutUint16(pkt6[44:46], probeID)
	binary.BigEndian.PutUint16(pkt6[46:48], probeSeq)
	matchingV6 := &icmp.Message{
		Type: ipv6.ICMPTypeTimeExceeded,
		Body: &icmp.TimeExceeded{Data: pkt6},
	}
	if !icmpErrorMatchesProbe(matchingV6, target6, probeID, probeSeq, false) {
		t.Fatal("expected matching IPv6 TimeExceeded to match probe")
	}
	pkt6WrongID := append([]byte(nil), pkt6...)
	binary.BigEndian.PutUint16(pkt6WrongID[44:46], probeID+1)
	if icmpErrorMatchesProbe(&icmp.Message{Type: ipv6.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: pkt6WrongID}}, target6, probeID, probeSeq, false) {
		t.Fatal("IPv6 TimeExceeded with mismatched ID must not match raw socket probe")
	}
	if !icmpErrorMatchesProbe(&icmp.Message{Type: ipv6.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: pkt6WrongID}}, target6, probeID, probeSeq, true) {
		t.Fatal("unprivileged IPv6 TimeExceeded with matching seq should match")
	}
}

func TestTerminalSessionRaceSafety(t *testing.T) {
	session := &terminalSession{created: time.Now(), stop: make(chan struct{})}
	session.touch()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				session.touch()
				_ = session.lastActivity()
				if idx%2 == 0 {
					session.setCloseReason(interactiveReasonShellExited)
				} else {
					_ = session.getCloseReason()
				}
			}
		}(i)
	}
	wg.Wait()
	if got := session.getCloseReason(); got != interactiveReasonShellExited {
		t.Fatalf("closeReason = %q, want %q", got, interactiveReasonShellExited)
	}
}

func TestCoreWatchdogSkipsUnchangedStatusWriteAndCachesDigest(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigA)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	r := newRuntimeTestRunner(t, dir, kernel)
	cfg := r.Config()
	cfg.RestartCommand = "systemd-restart"
	r.storeConfig(cfg)
	status := &coreWatchdogStatus{Service: r.coreService(), ConfigPath: r.statePath(singBoxConfigFile)}

	t0 := time.Now().UTC()
	r.runCoreWatchdogCheck(context.Background(), status, t0)
	if status.State != coreWatchdogStateRunning || !status.RuntimeVerified {
		t.Fatalf("first check failed: %#v", status)
	}
	watchdogPath := r.statePath("core-watchdog.json")
	info1, err := os.Stat(watchdogPath)
	if err != nil {
		t.Fatalf("watchdog status not written on first check: %v", err)
	}
	// Second check 15s later with identical state must not rewrite core-watchdog.json.
	time.Sleep(15 * time.Millisecond)
	r.runCoreWatchdogCheck(context.Background(), status, t0.Add(15*time.Second))
	info2, err := os.Stat(watchdogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info1.ModTime().Equal(info2.ModTime()) {
		t.Fatalf("core-watchdog.json rewritten despite unchanged state: %v -> %v", info1.ModTime(), info2.ModTime())
	}
	// Check after refresh interval (5m+) rewrites with updated timestamp.
	r.runCoreWatchdogCheck(context.Background(), status, t0.Add(6*time.Minute))
	info3, err := os.Stat(watchdogPath)
	if err != nil {
		t.Fatal(err)
	}
	if info3.ModTime().Equal(info1.ModTime()) {
		t.Fatal("core-watchdog.json was not refreshed after coreWatchdogWriteRefresh")
	}
}

func TestVPNGateSkipsIdlePollingWhenEmptyObserved(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pools":[]}`))
	}))
	defer server.Close()

	r := New(Config{StateDir: t.TempDir()})
	r.mu.Lock()
	r.lastKernelCapabilities = []string{kernelCapabilityVPNGate}
	r.mu.Unlock()
	r.coreClient = &http.Client{Transport: roundTripFunc(func(q *http.Request) (*http.Response, error) {
		q.URL.Scheme = "http"
		q.URL.Host = server.Listener.Addr().String()
		return http.DefaultTransport.RoundTrip(q)
	})}

	r.reconcileVPNGate(context.Background())
	if got := hits.Load(); got != 1 {
		t.Fatalf("first reconcile hits = %d, want 1", got)
	}
	// Subsequent idle ticks with no plans must skip polling.
	r.reconcileVPNGate(context.Background())
	r.reconcileVPNGate(context.Background())
	if got := hits.Load(); got != 1 {
		t.Fatalf("idle reconcile should skip polling once empty observed, got %d hits", got)
	}
	// Waking VPNGate (e.g. after deployment) resets emptyObserved so the next check polls again.
	r.wakeVPNGate()
	r.reconcileVPNGate(context.Background())
	if got := hits.Load(); got != 2 {
		t.Fatalf("reconcile after wakeVPNGate hits = %d, want 2", got)
	}
}

func TestTrafficStreamWireBatchFiltersOldSettledStreamsAndSortsDeterministically(t *testing.T) {
	now := time.Now().UTC()
	state := &trafficLocalState{
		Streams: map[string]*trafficStreamState{
			"k-b": {
				Source: trafficSourceCore, SnapshotKey: "k-b", UserID: 2, InboundID: 1, PeriodKey: "2026-12", CounterEpoch: "ep-1",
				Status: trafficStatusHealthy, LastObservedAt: now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			},
			"k-a": {
				Source: trafficSourceCore, SnapshotKey: "k-a", UserID: 1, InboundID: 1, PeriodKey: "2026-12", CounterEpoch: "ep-1",
				Status: trafficStatusHealthy, LastObservedAt: now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			},
			"k-old-settled": {
				Source: trafficSourceCore, SnapshotKey: "k-old-settled", UserID: 3, InboundID: 1, PeriodKey: "2026-12", CounterEpoch: "ep-1",
				Status: trafficStatusHealthy, LastObservedAt: now.Add(-15 * time.Minute).Format(time.RFC3339Nano),
			},
			"k-old-recovering": {
				Source: trafficSourceCore, SnapshotKey: "k-old-recovering", UserID: 4, InboundID: 1, PeriodKey: "2026-12", CounterEpoch: "ep-1",
				Status: trafficStatusRecovering, LastObservedAt: now.Add(-20 * time.Minute).Format(time.RFC3339Nano),
			},
		},
	}
	batch := trafficStreamWireBatch(state, nil)
	if len(batch) != 3 {
		t.Fatalf("wire batch len = %d, want 3 (old settled stream should be filtered): %#v", len(batch), batch)
	}
	wantA := trafficStreamID(trafficSourceCore, "k-a")
	wantB := trafficStreamID(trafficSourceCore, "k-b")
	wantRec := trafficStreamID(trafficSourceCore, "k-old-recovering")
	firstHealthy, secondHealthy := wantA, wantB
	if secondHealthy < firstHealthy {
		firstHealthy, secondHealthy = secondHealthy, firstHealthy
	}
	if batch[0].StreamID != wantRec || batch[1].StreamID != firstHealthy || batch[2].StreamID != secondHealthy {
		t.Fatalf("wire batch not prioritized and deterministically sorted: got %+v, want [%s %s %s]",
			[]string{batch[0].StreamID, batch[1].StreamID, batch[2].StreamID}, wantRec, firstHealthy, secondHealthy)
	}
}
