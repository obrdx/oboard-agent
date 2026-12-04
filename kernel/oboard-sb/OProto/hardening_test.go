// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type blackholeConn struct {
	net.Conn
	drop atomic.Bool
}

func (c *blackholeConn) Read(p []byte) (int, error) {
	if c.drop.Load() {
		// Simulate silent NAT/firewall conntrack drop: block until closed.
		buf := make([]byte, 1)
		for {
			_, err := c.Conn.Read(buf)
			if err != nil {
				return 0, err
			}
			if !c.drop.Load() {
				return c.Conn.Read(p)
			}
		}
	}
	return c.Conn.Read(p)
}

func (c *blackholeConn) Write(p []byte) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func TestTCPKeepaliveEvictsZombieHalfOpenLink(t *testing.T) {
	origInterval, origTimeout, origIdle := tcpKeepaliveInterval, tcpKeepaliveTimeout, tcpClientIdleLinkTimeout
	tcpKeepaliveInterval = 40 * time.Millisecond
	tcpKeepaliveTimeout = 70 * time.Millisecond
	tcpClientIdleLinkTimeout = 5 * time.Second
	defer func() {
		tcpKeepaliveInterval, tcpKeepaliveTimeout, tcpClientIdleLinkTimeout = origInterval, origTimeout, origIdle
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	p := PSKCredential{Handle: [8]byte{111}, Key: [16]byte{112}, ClientID: [16]byte{113}, ServerID: [16]byte{114}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(p), Target: "127.0.0.1:8080"}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCP(ctx, ln, peers, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.ConnHandshakeSuccess(nil) == nil {
				_, _ = io.Copy(f, f)
			}
		})
	}()
	defer func() { cancel(); <-srvDone }()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	bh := &blackholeConn{Conn: raw}
	link, err := OpenTCPLink(ctx, bh, p)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()

	// Healthy link must survive multiple keepalive intervals via PING/PONG.
	time.Sleep(150 * time.Millisecond)
	select {
	case <-link.closeCh:
		t.Fatal("healthy link was prematurely closed during keepalive")
	default:
	}

	// Simulate silent blackhole (zombie half-open NAT drop): PING will time out and evict link.
	bh.drop.Store(true)
	select {
	case <-link.closeCh:
	case <-time.After(1 * time.Second):
		t.Fatal("zombie half-open link was not evicted after keepalive timeout")
	}
}

func TestTCPIdleUDPFlowAndIdleLinkReaping(t *testing.T) {
	origKA, origIdleUDP, origIdleLink := tcpKeepaliveInterval, tcpIdleUDPFlowTimeout, tcpClientIdleLinkTimeout
	tcpKeepaliveInterval = 5 * time.Second
	tcpIdleUDPFlowTimeout = 60 * time.Millisecond
	tcpClientIdleLinkTimeout = 80 * time.Millisecond
	defer func() {
		tcpKeepaliveInterval, tcpIdleUDPFlowTimeout, tcpClientIdleLinkTimeout = origKA, origIdleUDP, origIdleLink
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	p := PSKCredential{Handle: [8]byte{121}, Key: [16]byte{122}, ClientID: [16]byte{123}, ServerID: [16]byte{124}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(p), Targets: []string{"*:*"}, AllowPrivate: true}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCP(ctx, ln, peers, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.IsDatagram() && f.PacketConnHandshakeSuccess(nil) == nil {
				var b [1024]byte
				for {
					n, addr, err := f.ReadFrom(b[:])
					if err != nil {
						return
					}
					_, _ = f.WriteTo(b[:n], addr)
				}
			}
		})
	}()
	defer func() { cancel(); <-srvDone }()

	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	})
	defer client.Close()

	flow, err := client.OpenPacket(ctx, Request{Route: p.Route, Grant: p.Grant, HopLimit: 8, Target: "127.0.0.1:9999", PacketAddr: true})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	link := flow.link

	// Wait for idle UDP flow reap, then idle TCP link reap.
	select {
	case <-link.closeCh:
	case <-time.After(2 * time.Second):
		t.Fatal("idle UDP flow and idle TCP link were not reaped")
	}
}

func TestTCPClientGetLinkDoesNotBlockWarmLinksDuringSlowDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	p := PSKCredential{Handle: [8]byte{131}, Key: [16]byte{132}, ClientID: [16]byte{133}, ServerID: [16]byte{134}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(p), Target: "127.0.0.1:8080"}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCP(ctx, ln, peers, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.ConnHandshakeSuccess(nil) == nil {
				_, _ = io.Copy(f, f)
			}
		})
	}()
	defer func() { cancel(); <-srvDone }()

	var dialCount atomic.Int32
	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		if dialCount.Add(1) == 2 {
			close(slowStarted)
			select {
			case <-releaseSlow:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	})
	client.SetMaxLinks(2)
	defer func() {
		select {
		case <-releaseSlow:
		default:
			close(releaseSlow)
		}
		_ = client.Close()
	}()

	req := Request{Route: p.Route, Grant: p.Grant, HopLimit: 8, Target: "127.0.0.1:8080"}
	// Open 2 streams on the first warm link so the 3rd stream triggers pool expansion (2nd dial).
	f1, err := client.Open(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer f1.Close()
	f2, err := client.Open(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()

	// Trigger slow 2nd dial in background.
	f3Done := make(chan *TCPFlow, 1)
	go func() {
		f3, err := client.Open(ctx, req)
		if err == nil {
			f3Done <- f3
		}
	}()
	<-slowStarted

	// While the 2nd dial is stalled, Snapshot AND opening a 4th stream on the warm link MUST NOT block on c.mu!
	start := time.Now()
	snap := client.Snapshot()
	if snap.DialingLinks != 1 || snap.ActiveLinks != 1 {
		t.Fatalf("expected 1 active + 1 dialing link, got %+v", snap)
	}
	f4, err := client.Open(ctx, req)
	if err != nil {
		t.Fatalf("warm link stream open failed while slow dial in progress: %v", err)
	}
	defer f4.Close()
	if _, err := f4.Write([]byte("fast-warm")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 9)
	if _, err := io.ReadFull(f4, got); err != nil || string(got) != "fast-warm" {
		t.Fatalf("warm stream echo failed: %q %v", got, err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("warm link operation blocked during slow dial (%v)", elapsed)
	}

	close(releaseSlow)
	f3 := <-f3Done
	_ = f3.Close()
}

func TestGracefulGOAWAYDrainsActiveFlowAndOpensFreshLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	p := PSKCredential{Handle: [8]byte{141}, Key: [16]byte{142}, ClientID: [16]byte{143}, ServerID: [16]byte{144}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(p), Target: "127.0.0.1:8080"}})
	if err != nil {
		t.Fatal(err)
	}
	store := NewTCPPeerStore(peers)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCPWithOptions(ctx, ln, nil, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.ConnHandshakeSuccess(nil) == nil {
				_, _ = io.Copy(f, f)
				_ = f.CloseWrite()
			}
		}, TCPServerOptions{PeerStore: store})
	}()
	defer func() { cancel(); <-srvDone }()

	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	})
	defer client.Close()

	req := Request{Route: p.Route, Grant: p.Grant, HopLimit: 8, Target: "127.0.0.1:8080"}
	f1, err := client.Open(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	link1 := f1.link
	if _, err := f1.Write([]byte("before-goaway")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(f1, buf[:13]); err != nil || string(buf[:13]) != "before-goaway" {
		t.Fatalf("unexpected reply: %q %v", buf[:13], err)
	}

	// Start server-side GOAWAY drain on link1 while f1 is still active.
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		store.DrainAll(3 * time.Second)
	}()

	// Wait until client observes draining=true from GOAWAY.
	deadline := time.Now().Add(2 * time.Second)
	for {
		link1.mu.Lock()
		draining := link1.draining
		link1.mu.Unlock()
		if draining {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client did not receive GOAWAY draining flag")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// New stream f2 must NOT reuse draining link1 — it must open a brand-new link!
	f2, err := client.Open(ctx, req)
	if err != nil {
		t.Fatalf("fresh open after GOAWAY failed: %v", err)
	}
	defer f2.Close()
	if f2.link == link1 {
		t.Fatal("expected new stream after GOAWAY to open a fresh TCPLink")
	}

	// Existing stream f1 must finish cleanly while link1 is draining.
	if _, err := f1.Write([]byte("after-goaway")); err != nil {
		t.Fatalf("active flow write during GOAWAY drain failed: %v", err)
	}
	if _, err := io.ReadFull(f1, buf[:12]); err != nil || string(buf[:12]) != "after-goaway" {
		t.Fatalf("active flow read during GOAWAY drain failed: %q %v", buf[:12], err)
	}
	_ = f1.CloseWrite()
	_, _ = io.Copy(io.Discard, f1)
	_ = f1.Close()

	select {
	case <-drainDone:
	case <-time.After(2 * time.Second):
		t.Fatal("DrainAll did not exit promptly once active flow closed")
	}
}

func TestPacingTimeoutDoesNotDesyncSendBytesOrKillLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	p := PSKCredential{Handle: [8]byte{151}, Key: [16]byte{152}, ClientID: [16]byte{153}, ServerID: [16]byte{154}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(p), Target: "127.0.0.1:8080"}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCP(ctx, ln, peers, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.ConnHandshakeSuccess(nil) == nil {
				_, _ = io.Copy(f, f)
			}
		})
	}()
	defer func() { cancel(); <-srvDone }()

	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	})
	defer client.Close()
	client.SetMaxLinks(1)
	if err := client.SetShaping(&ShapingConfig{
		PacingMaxDelayMs: 25,
		TargetRateKBps:   16,
	}); err != nil {
		t.Fatal(err)
	}

	req := Request{Route: p.Route, Grant: p.Grant, HopLimit: 8, Target: "127.0.0.1:8080"}
	f1, err := client.Open(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := client.Open(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	if f1.link != f2.link {
		t.Fatal("expected f1 and f2 to share one TCPLink")
	}

	// Prime burstBytes on f1 so pacing kicks in, then abort a write mid-pacing via write deadline.
	chunk := bytes.Repeat([]byte{'a'}, 32<<10)
	if _, err := f1.Write(chunk); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(f1, make([]byte, len(chunk))); err != nil {
		t.Fatal(err)
	}
	_ = f1.SetWriteDeadline(time.Now().Add(2 * time.Millisecond))
	_, _ = f1.Write(chunk) // expected to time out during pacing
	_ = f1.Close()

	// Sibling flow f2 on the SAME TCPLink must remain healthy (proving server did not see a sendBytes mismatch).
	_ = f2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := f2.Write([]byte("sibling-ok")); err != nil {
		t.Fatalf("sibling flow write failed after pacing timeout: %v", err)
	}
	got := make([]byte, 10)
	if _, err := io.ReadFull(f2, got); err != nil || string(got) != "sibling-ok" {
		t.Fatalf("sibling flow read failed: %q %v", got, err)
	}
}

func TestStealthHandleX25519PFSAndAntiProbingDrain(t *testing.T) {
	p := PSKCredential{Handle: [8]byte{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44}, Key: [16]byte{9}, ClientID: [16]byte{8}, ServerID: [16]byte{7}, Route: 1, Grant: 2}
	match := matchSinglePeer(p)

	captureHello := func() []byte {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		rec := &recordingHandshakeConn{Conn: c}
		done := make(chan error, 1)
		go func() { _, _, err := serverTCPHandshake(s, match); done <- err }()
		if _, err := clientTCPHandshake(rec, p); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return bytes.Clone(rec.wire.Bytes()[:clientHelloSize])
	}

	ch1 := captureHello()
	ch2 := captureHello()
	if bytes.Contains(ch1, p.Handle[:]) || bytes.Contains(ch2, p.Handle[:]) {
		t.Fatal("plaintext handle leaked into ClientHello wire bytes")
	}
	if bytes.Equal(ch1[:24], ch2[:24]) || bytes.Equal(ch1[16:24], ch2[16:24]) {
		t.Fatal("ClientHello prefix/peer tag repeated across connections")
	}

	// Verify anti-active-probing silent drain absorbs HTTP probes instead of instant reset.
	origDelay := antiProbeMaxDelay
	antiProbeMaxDelay = 550 * time.Millisecond
	defer func() { antiProbeMaxDelay = origDelay }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(p), Target: "127.0.0.1:8080"}})
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCP(ctx, ln, peers, func(_ context.Context, f *TCPFlow, _ Request) { _ = f.Close() })
	}()
	defer func() { cancel(); <-srvDone }()

	probe, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	start := time.Now()
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	_ = probe.(*net.TCPConn).CloseWrite()
	resp, _ := io.ReadAll(probe)
	elapsed := time.Since(start)
	if len(resp) != 0 {
		t.Fatalf("anti-probe leaked %d response bytes to active prober", len(resp))
	}
	if elapsed < 300*time.Millisecond {
		t.Fatalf("server closed probe too quickly (%v), expected silent anti-probe drain >= 300ms", elapsed)
	}
}

func TestTCPPeerStoreHotReloadAndInstantRevocation(t *testing.T) {
	origDelay := antiProbeMaxDelay
	antiProbeMaxDelay = 0
	defer func() { antiProbeMaxDelay = origDelay }()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	pA := PSKCredential{Handle: [8]byte{201}, Key: [16]byte{202}, ClientID: [16]byte{203}, ServerID: [16]byte{204}, Route: 1, Grant: 2}
	pB := PSKCredential{Handle: [8]byte{211}, Key: [16]byte{212}, ClientID: [16]byte{213}, ServerID: [16]byte{214}, Route: 1, Grant: 2}

	peersA, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(pA), Target: "127.0.0.1:8080", RouteTag: "user-a"}})
	if err != nil {
		t.Fatal(err)
	}
	peersAB, err := ParseTCPPeers([]TCPPeerConfig{
		{Credential: EncodePSKCredential(pA), Target: "127.0.0.1:8080", RouteTag: "user-a"},
		{Credential: EncodePSKCredential(pB), Target: "127.0.0.1:8080", RouteTag: "user-b"},
	})
	if err != nil {
		t.Fatal(err)
	}
	peersB, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(pB), Target: "127.0.0.1:8080", RouteTag: "user-b"}})
	if err != nil {
		t.Fatal(err)
	}

	store := NewTCPPeerStore(peersA)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCPWithOptions(ctx, ln, nil, func(_ context.Context, f *TCPFlow, r Request) {
			defer f.Close()
			if f.ConnHandshakeSuccess(nil) == nil {
				_, _ = f.Write([]byte(r.RouteTag + ":"))
				_, _ = io.Copy(f, f)
			}
		}, TCPServerOptions{PeerStore: store})
	}()
	defer func() { cancel(); <-srvDone }()

	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	cA := NewTCPClient(ctx, pA, false, dial)
	defer cA.Close()
	cB := NewTCPClient(ctx, pB, false, dial)
	defer cB.Close()

	req := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:8080"}
	fA, err := cA.Open(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer fA.Close()
	buf := make([]byte, 32)
	if _, err := io.ReadFull(fA, buf[:7]); err != nil || string(buf[:7]) != "user-a:" {
		t.Fatalf("peer A greeting: %q %v", buf[:7], err)
	}

	// Before hot-reload, peer B must be rejected.
	if _, err := cB.Open(ctx, req); err == nil {
		t.Fatal("expected peer B to fail before hot-reload")
	}

	// Hot-reload to add peer B while retaining peer A -> peer A stays alive AND peer B works immediately!
	store.Replace(peersAB)
	if _, err := fA.Write([]byte("alive")); err != nil {
		t.Fatalf("peer A disrupted by hot-reload: %v", err)
	}
	if _, err := io.ReadFull(fA, buf[:5]); err != nil || string(buf[:5]) != "alive" {
		t.Fatalf("peer A echo after hot-reload: %q %v", buf[:5], err)
	}
	fB, err := cB.Open(ctx, req)
	if err != nil {
		t.Fatalf("peer B failed after hot-reload: %v", err)
	}
	defer fB.Close()
	if _, err := io.ReadFull(fB, buf[:7]); err != nil || string(buf[:7]) != "user-b:" {
		t.Fatalf("peer B greeting: %q %v", buf[:7], err)
	}

	// Revoke peer A -> peer A's active link is closed immediately, while peer B continues undisturbed!
	store.Replace(peersB)
	select {
	case <-fA.link.closeCh:
	case <-time.After(1 * time.Second):
		t.Fatal("revoked peer A link was not evicted immediately")
	}
	if _, err := fB.Write([]byte("still-ok")); err != nil {
		t.Fatalf("peer B disrupted by revoking peer A: %v", err)
	}
	if _, err := io.ReadFull(fB, buf[:8]); err != nil || string(buf[:8]) != "still-ok" {
		t.Fatalf("peer B echo: %q %v", buf[:8], err)
	}

	snap := store.Snapshot()
	if snap.PeerCount != 1 || snap.ActiveLinks != 1 || snap.ActiveFlows != 1 {
		t.Fatalf("unexpected inbound snapshot: %+v", snap)
	}
}

func TestCold0RTTFullConeUDPPacketSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	var admitted atomic.Bool
	epoch := [16]byte{0x42}
	p := PSKCredential{Handle: [8]byte{221}, Key: [16]byte{222}, ClientID: [16]byte{223}, ServerID: [16]byte{224}, Route: 1, Grant: 2}
	req := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:5353", PacketAddr: true}
	early, err := makeEarlyPacketOpen(req, false, false, false)
	if err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		k, _, err := negotiateTCPServer(server, matchSinglePeer(p),
			func(_ PSKCredential, _ coldReplayID, _ int64, gotEpoch [16]byte, got Request, isPacket bool) error {
				if !isPacket || !got.PacketAddr || gotEpoch != epoch || got != req || !admitted.CompareAndSwap(false, true) {
					return errColdReplayDisabled
				}
				return nil
			})
		if err != nil {
			t.Errorf("server 0-RTT UDP handshake failed: %v", err)
			return
		}
		l, err := startTCPLinkEx(ctx, server, k, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if !f.IsDatagram() || !f.HasPacketAddr() {
				t.Errorf("expected PacketAddr datagram flow")
				return
			}
			if f.PacketConnHandshakeSuccess(nil) != nil {
				return
			}
			var b [1024]byte
			n, dst, err := f.ReadFrom(b[:])
			if err != nil {
				return
			}
			_, _ = f.WriteTo(append([]byte("ok:"), b[:n]...), dst)
		}, func(r Request, isDatagram bool) (string, bool) { return "", isDatagram }, nil, netip.AddrPort{}, false, false, false, nil)
		if err != nil {
			t.Errorf("startTCPLinkEx: %v", err)
			return
		}
		<-l.closeCh
	}()

	k, err := negotiateTCPClient(client, p, early, epoch)
	if err != nil {
		t.Fatal(err)
	}
	l, err := startTCPLink(ctx, client, k, nil, nil, nil, netip.AddrPort{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	l.mu.Lock()
	f := l.flows[1]
	l.mu.Unlock()
	select {
	case ok := <-f.openResult:
		if !ok {
			t.Fatal("0-RTT UDP open rejected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for 0-RTT UDP openOK")
	}

	target2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5454}
	if _, err := f.WriteTo([]byte("hello-0rtt-udp"), target2); err != nil {
		t.Fatalf("0-RTT UDP write failed: %v", err)
	}
	rx := make([]byte, 128)
	n, from, err := f.ReadFrom(rx)
	if err != nil || from.String() != target2.String() || string(rx[:n]) != "ok:hello-0rtt-udp" {
		t.Fatalf("0-RTT UDP reply mismatch: %q from=%v err=%v", rx[:n], from, err)
	}
	_ = l.Close()
	wg.Wait()
}

func TestOProtoDownstreamUDPUnsupportedFastRejectKeepsTCPHealthy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := PSKCredential{
		Handle:   [8]byte{9, 1, 9, 7},
		Key:      [16]byte{1, 9, 7, 1, 9, 7},
		ClientID: [16]byte{1},
		ServerID: [16]byte{2},
		Route:    197,
		Grant:    197,
	}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{
		Credential:   EncodePSKCredential(p),
		Targets:      []string{"*:*"},
		AllowPrivate: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var serverUDPOpens atomic.Int32
	go func() {
		_ = ServeTCP(ctx, ln, peers, func(fctx context.Context, f *TCPFlow, r Request) {
			defer f.Close()
			if f.IsDatagram() {
				serverUDPOpens.Add(1)
				// Simulate APOL FxxkClient SOCKS5 rejecting UDP ASSOCIATE with code=7.
				_ = f.HandshakeFailure(errors.New("socks5: request rejected, code=7"))
				return
			}
			if f.ConnHandshakeSuccess(nil) != nil {
				return
			}
			_, _ = io.Copy(f, f)
		})
	}()

	client := NewTCPClient(ctx, p, false, func(dctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(dctx, "tcp", ln.Addr().String())
	})
	defer client.Close()

	// Warm TCP stream stays open across UDP rejections.
	stream, err := client.Open(ctx, Request{Route: p.Route, Grant: p.Grant, HopLimit: 8, Target: "1.1.1.1:443"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(stream, got); err != nil || string(got) != "before" {
		t.Fatalf("tcp before = %q err=%v", got, err)
	}

	// First UDP open hits server once and receives openErrUDPUnsupported (code 8);
	// subsequent 20 UDP/QUIC opens must fast-reject locally in 0 ms without hitting server again.
	for i := 0; i < 20; i++ {
		start := time.Now()
		_, uerr := client.OpenPacket(ctx, Request{Route: p.Route, Grant: p.Grant, HopLimit: 8, Target: "1.1.1.1:443", PacketAddr: true})
		if !errors.Is(uerr, ErrDownstreamUDPUnsupported) {
			t.Fatalf("udp attempt %d: want ErrDownstreamUDPUnsupported, got %v", i, uerr)
		}
		if i > 0 && time.Since(start) > 10*time.Millisecond {
			t.Fatalf("udp attempt %d was not fast-rejected: took %v", i, time.Since(start))
		}
	}
	if n := serverUDPOpens.Load(); n != 1 {
		t.Fatalf("server received %d UDP opens, want exactly 1", n)
	}
	if !client.Snapshot().DownstreamUDPUnsupported {
		t.Fatal("expected Snapshot().DownstreamUDPUnsupported == true")
	}

	// Existing TCP stream AND a fresh TCP stream continue working normally.
	if _, err := stream.Write([]byte("after!")); err != nil {
		t.Fatalf("tcp write after UDP code=7 failed: %v", err)
	}
	if _, err := io.ReadFull(stream, got); err != nil || string(got) != "after!" {
		t.Fatalf("tcp after = %q err=%v", got, err)
	}
	stream2, err := client.Open(ctx, Request{Route: p.Route, Grant: p.Grant, HopLimit: 8, Target: "1.1.1.1:80"})
	if err != nil {
		t.Fatalf("second tcp open failed: %v", err)
	}
	defer stream2.Close()
	if _, err := stream2.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream2, got); err != nil || string(got) != "second" {
		t.Fatalf("tcp second = %q err=%v", got, err)
	}
}
