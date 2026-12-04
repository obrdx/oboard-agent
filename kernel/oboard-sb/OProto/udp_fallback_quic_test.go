// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// dropUDPConn wraps a connected UDP socket so tests can blackhole/restore UDP dynamically.
type dropUDPConn struct {
	net.Conn
	drop *atomic.Bool
}

func (c *dropUDPConn) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		if err != nil {
			return 0, err
		}
		if c.drop.Load() {
			continue
		}
		return n, nil
	}
}

func (c *dropUDPConn) Write(p []byte) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func startUDPEchoTCPServer(t *testing.T, ctx context.Context, p PSKCredential, targets []string, withNativeUDP bool) (net.Addr, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hub *NativeUDPHub
	if withNativeUDP {
		pkt, err := net.ListenPacket("udp", ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			t.Fatal(err)
		}
		hub = NewNativeUDPHub(pkt)
	}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{
		Credential:   EncodePSKCredential(p),
		Targets:      targets,
		AllowPrivate: true,
	}})
	if err != nil {
		if hub != nil {
			_ = hub.Close()
		}
		_ = ln.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ServeTCPWithOptions(ctx, ln, peers, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.IsDatagram() {
				if f.PacketConnHandshakeSuccess(nil) != nil {
					return
				}
				buf := make([]byte, 65507)
				for {
					n, err := f.Read(buf)
					if err != nil {
						return
					}
					if _, err := f.Write(buf[:n]); err != nil {
						return
					}
				}
			}
			if f.ConnHandshakeSuccess(nil) == nil {
				_, _ = io.Copy(f, f)
				_ = f.CloseWrite()
			}
		}, TCPServerOptions{Hub: hub})
	}()
	return ln.Addr(), func() {
		_ = ln.Close()
		if hub != nil {
			_ = hub.Close()
		}
		<-done
	}
}

func TestAutoUDPFastBackoffZeroStallFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	p := PSKCredential{Handle: [8]byte{11}, Key: [16]byte{12}, ClientID: [16]byte{13}, ServerID: [16]byte{14}, Route: 1, Grant: 2}
	req := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"}
	addr, stop := startUDPEchoTCPServer(t, ctx, p, []string{"127.0.0.1:18080"}, true)
	defer func() { cancel(); stop() }()

	var dropped atomic.Bool
	dropped.Store(true) // UDP completely blocked from the start.
	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	}, NativeUDPOptions{
		Required: false,
		Dial: func(ctx context.Context) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "udp", addr.String())
			if err != nil {
				return nil, err
			}
			return &dropUDPConn{Conn: c, drop: &dropped}, nil
		},
	})
	defer client.Close()

	// First open probes fast and falls back to UoT well under the old 4s timeout.
	t0 := time.Now()
	first, err := client.OpenPacket(ctx, req)
	if err != nil {
		t.Fatalf("first auto UDP fallback failed: %v", err)
	}
	firstDur := time.Since(t0)
	if firstDur > 2*time.Second {
		t.Fatalf("first auto UDP fallback took too long: %v (expected <2s)", firstDur)
	}
	if first.native {
		t.Fatal("expected UoT fallback when UDP is blackholed")
	}
	_ = first.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := first.Write([]byte("hello uot")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := first.Read(buf)
	if err != nil || string(buf[:n]) != "hello uot" {
		t.Fatalf("UoT echo mismatch: %q %v", buf[:n], err)
	}
	_ = first.Close()

	// Subsequent opens must hit the degraded backoff cache and fall back to UoT in ~0ms.
	t1 := time.Now()
	for i := 0; i < 8; i++ {
		f, err := client.OpenPacket(ctx, req)
		if err != nil {
			t.Fatalf("cached fallback open #%d failed: %v", i, err)
		}
		if f.native {
			t.Fatalf("cached fallback #%d unexpectedly used native UDP", i)
		}
		_ = f.Close()
	}
	if d := time.Since(t1); d > 500*time.Millisecond {
		t.Fatalf("8 cached UoT fallbacks stalled for %v (expected near-0ms)", d)
	}
}

func TestAutoUDPMidFlowBlackoutSeamlessUoTAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := PSKCredential{Handle: [8]byte{21}, Key: [16]byte{22}, ClientID: [16]byte{23}, ServerID: [16]byte{24}, Route: 1, Grant: 2}
	req := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"}
	addr, stop := startUDPEchoTCPServer(t, ctx, p, []string{"127.0.0.1:18080"}, true)
	defer func() { cancel(); stop() }()

	var dropped atomic.Bool
	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	}, NativeUDPOptions{
		Required: false,
		Dial: func(ctx context.Context) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "udp", addr.String())
			if err != nil {
				return nil, err
			}
			return &dropUDPConn{Conn: c, drop: &dropped}, nil
		},
	})
	defer client.Close()

	flow, err := client.OpenPacket(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !flow.native || !flow.allowFallback {
		t.Fatalf("expected auto native+fallback flow, got native=%t allowFallback=%t", flow.native, flow.allowFallback)
	}
	_ = flow.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Immediately supports 1200-byte RFC 9000 QUIC Initial over native UDP (1240-byte fast probe).
	if lim := flow.link.nativeUDP.limit(); lim < 1200 {
		t.Fatalf("initial native UDP payload limit = %d, want >= 1200", lim)
	}
	quicInit := bytes.Repeat([]byte{0x41}, 1200)
	if _, err := flow.Write(quicInit); err != nil {
		t.Fatalf("1200-byte native UDP write failed: %v", err)
	}
	rx := make([]byte, 4096)
	n, err := flow.Read(rx)
	if err != nil || !bytes.Equal(rx[:n], quicInit) {
		t.Fatalf("1200-byte native UDP echo failed: %d %v", n, err)
	}
	// Verify native packet did NOT consume TCP flow sendBytes.
	flow.link.mu.Lock()
	tcpSentBefore := flow.sendBytes
	flow.link.mu.Unlock()
	if tcpSentBefore != 0 {
		t.Fatalf("native UDP consumed TCP sendBytes=%d", tcpSentBefore)
	}

	// 2. Oversized 2048-byte packet (>1400 MTU) seamlessly falls back to TCP UoT on the SAME open flow.
	oversize := bytes.Repeat([]byte{0x5a}, 2048)
	if _, err := flow.Write(oversize); err != nil {
		t.Fatalf("oversize auto UDP fallback write failed: %v", err)
	}
	n, err = flow.Read(rx)
	if err != nil || !bytes.Equal(rx[:n], oversize) {
		t.Fatalf("oversize auto UDP fallback echo failed: %d %v", n, err)
	}
	flow.link.mu.Lock()
	tcpSentAfterOversize := flow.sendBytes
	flow.link.mu.Unlock()
	if tcpSentAfterOversize != 2048 {
		t.Fatalf("expected TCP fallback sendBytes=2048, got %d", tcpSentAfterOversize)
	}

	// 3. Simulate mid-flow UDP blackout: drop UDP and advance keepalive timestamp so channel degrades immediately.
	dropped.Store(true)
	u := flow.link.nativeUDP
	u.mu.Lock()
	u.active.localSize = 0
	u.markDegradedLocked(time.Now())
	u.mu.Unlock()

	msg := []byte("seamless mid-flow uot after udp blackout")
	if _, err := flow.Write(msg); err != nil {
		t.Fatalf("mid-flow blackout UoT write failed: %v", err)
	}
	n, err = flow.Read(rx)
	if err != nil || !bytes.Equal(rx[:n], msg) {
		t.Fatalf("mid-flow blackout UoT echo failed: %q %v", rx[:n], err)
	}
	flow.link.mu.Lock()
	tcpSentAfterBlackout := flow.sendBytes
	flow.link.mu.Unlock()
	if tcpSentAfterBlackout != 2048+uint64(len(msg)) {
		t.Fatalf("expected TCP fallback sendBytes=%d, got %d", 2048+len(msg), tcpSentAfterBlackout)
	}

	// 4. Restore UDP and trigger reprobe: SAME open flow resumes native UDP without consuming TCP sendBytes.
	dropped.Store(false)
	u.reprobeNow()
	deadline := time.Now().Add(5 * time.Second)
	for u.limit() < 1200 {
		if time.Now().After(deadline) {
			t.Fatal("native UDP did not recover after UDP restored")
		}
		time.Sleep(25 * time.Millisecond)
	}
	recovered := []byte("back on native udp")
	if _, err := flow.Write(recovered); err != nil {
		t.Fatalf("recovered native UDP write failed: %v", err)
	}
	n, err = flow.Read(rx)
	if err != nil || !bytes.Equal(rx[:n], recovered) {
		t.Fatalf("recovered native UDP echo failed: %q %v", rx[:n], err)
	}
	flow.link.mu.Lock()
	tcpSentAfterRecover := flow.sendBytes
	flow.link.mu.Unlock()
	if tcpSentAfterRecover != tcpSentAfterBlackout {
		t.Fatalf("recovered packet unexpectedly used TCP (before=%d after=%d)", tcpSentAfterBlackout, tcpSentAfterRecover)
	}

	// 5. Close flow cleanly and verify the underlying TCPLink stays alive (exact CLOSE byte count match!).
	if err := flow.Close(); err != nil {
		t.Fatalf("close flow after mixed native/UoT traffic: %v", err)
	}
	checkStream, err := client.Open(ctx, req)
	if err != nil {
		t.Fatalf("TCPLink died after mixed native/UoT flow close: %v", err)
	}
	defer checkStream.Close()
	if _, err := checkStream.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(checkStream, rx[:2]); err != nil || string(rx[:2]) != "ok" {
		t.Fatalf("link health check after close failed: %q %v", rx[:2], err)
	}
}

func TestStrictNativeUDPFailsClosedOnBlackoutAndOversize(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := PSKCredential{Handle: [8]byte{31}, Key: [16]byte{32}, ClientID: [16]byte{33}, ServerID: [16]byte{34}, Route: 1, Grant: 2}
	req := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"}
	addr, stop := startUDPEchoTCPServer(t, ctx, p, []string{"127.0.0.1:18080"}, true)
	defer func() { cancel(); stop() }()

	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	}, NativeUDPOptions{
		Required: true,
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", addr.String())
		},
	})
	defer client.Close()

	flow, err := client.OpenPacket(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	if !flow.native || flow.allowFallback {
		t.Fatalf("expected strict native flow, got native=%t allowFallback=%t", flow.native, flow.allowFallback)
	}
	if _, err := flow.Write(make([]byte, 2000)); err == nil {
		t.Fatal("strict native UDP accepted oversized packet")
	}
	u := flow.link.nativeUDP
	u.mu.Lock()
	u.active.localSize = 0
	u.mu.Unlock()
	if _, err := flow.Write([]byte("blocked")); !errors.Is(err, errNativeUDPUnavailable) {
		t.Fatalf("strict native UDP did not fail closed on blackout: %v", err)
	}
}

func TestQuicModeRejectOnUoTAndReject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	p := PSKCredential{Handle: [8]byte{41}, Key: [16]byte{42}, ClientID: [16]byte{43}, ServerID: [16]byte{44}, Route: 1, Grant: 2}
	addr, stop := startUDPEchoTCPServer(t, ctx, p, []string{"127.0.0.1:443", "127.0.0.1:53"}, true)
	defer func() { cancel(); stop() }()

	var dropped atomic.Bool
	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	}, NativeUDPOptions{
		Required: false,
		Dial: func(ctx context.Context) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "udp", addr.String())
			if err != nil {
				return nil, err
			}
			return &dropUDPConn{Conn: c, drop: &dropped}, nil
		},
	})
	defer client.Close()
	if err := client.SetQuicMode(QuicModeRejectOnUoT); err != nil {
		t.Fatal(err)
	}

	req443 := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:443"}
	req53 := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:53"}

	// Healthy native UDP allows UDP/443.
	f443, err := client.OpenPacket(ctx, req443)
	if err != nil {
		t.Fatalf("reject_on_uot rejected UDP/443 while native UDP was healthy: %v", err)
	}
	_ = f443.Close()

	// Degrade native UDP -> UDP/443 must be rejected immediately, while UDP/53 still works via UoT!
	dropped.Store(true)
	u := f443.link.nativeUDP
	u.mu.Lock()
	u.active.localSize = 0
	u.markDegradedLocked(time.Now())
	u.mu.Unlock()

	if _, err := client.OpenPacket(ctx, req443); !errors.Is(err, errQUICRejected) {
		t.Fatalf("expected errQUICRejected for UDP/443 on degraded UoT, got %v", err)
	}
	f53, err := client.OpenPacket(ctx, req53)
	if err != nil {
		t.Fatalf("UDP/53 should still fall back to UoT under reject_on_uot: %v", err)
	}
	_ = f53.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := f53.Write([]byte("dns-query")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := f53.Read(buf)
	if err != nil || string(buf[:n]) != "dns-query" {
		t.Fatalf("DNS over UoT failed: %q %v", buf[:n], err)
	}
	_ = f53.Close()

	// QuicModeReject always rejects UDP/443 even without opening a link.
	if err := client.SetQuicMode(QuicModeReject); err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenPacket(ctx, req443); !errors.Is(err, errQUICRejected) {
		t.Fatalf("expected errQUICRejected under QuicModeReject, got %v", err)
	}
}

func TestDualClientQUICToTCPAutoFailoverAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Start a dual server: QUIC on UDP + Native TCP on TCP (same port).
	serverTLS, clientTLS, fingerprint := testTLS(t)
	p := PSKCredential{Handle: [8]byte{51}, Key: [16]byte{52}, ClientID: [16]byte{53}, ServerID: [16]byte{54}, Route: 1, Grant: 2}
	req := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"}

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	udpSock, err := net.ListenPacket("udp", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()

	qServer, err := NewServer(serverTLS, []Policy{{
		Fingerprint: fingerprint,
		Route:       1,
		Grant:       2,
		Target:      req.Target,
	}}, func(_ context.Context, f *DatagramFlow, _ Request) {
		defer f.Close()
		if f.PacketConnHandshakeSuccess(nil) != nil {
			return
		}
		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			if _, err := f.Write(buf[:n]); err != nil {
				return
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	qLn, err := qServer.Listen(udpSock)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = qServer.Serve(ctx, qLn, func(_ context.Context, s *Stream, _ Request) {
			defer s.Close()
			if s.ConnHandshakeSuccess(nil) == nil {
				_, _ = io.Copy(s, s)
				_ = s.CloseWrite()
			}
		})
	}()
	go func() {
		_ = ServeTCP(ctx, tcpLn, map[[8]byte]TCPPeer{p.Handle: {Credential: p, Target: req.Target}}, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.IsDatagram() {
				if f.PacketConnHandshakeSuccess(nil) != nil {
					return
				}
				buf := make([]byte, 4096)
				for {
					n, err := f.Read(buf)
					if err != nil {
						return
					}
					if _, err := f.Write(buf[:n]); err != nil {
						return
					}
				}
			}
			if f.ConnHandshakeSuccess(nil) == nil {
				_, _ = io.Copy(f, f)
				_ = f.CloseWrite()
			}
		})
	}()

	var blockUDP atomic.Bool
	blockUDP.Store(true) // Start with UDP completely blocked!
	qClient, err := NewClient(clientTLS, func(ctx context.Context) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "udp", tcpLn.Addr().String())
		if err != nil {
			return nil, err
		}
		return &dropUDPConn{Conn: c, drop: &blockUDP}, nil
	}, ClientOptions{HandshakeTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	tClient := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", tcpLn.Addr().String())
	})
	dual, err := NewDualClient(qClient, tClient, DualClientOptions{
		ProbeTimeout: 300 * time.Millisecond,
		BackoffMin:   400 * time.Millisecond,
		BackoffMax:   time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dual.Close()

	// 1. With UDP blocked, TCP stream fails over to Native TCP cleanly.
	s1, err := dual.Open(ctx, req)
	if err != nil {
		t.Fatalf("DualClient TCP failover failed: %v", err)
	}
	if _, ok := s1.(*TCPFlow); !ok {
		t.Fatalf("expected *TCPFlow fallback while UDP blocked, got %T", s1)
	}
	if dual.ActiveTransport() != "tcp" {
		t.Fatalf("expected active transport tcp, got %s", dual.ActiveTransport())
	}
	if _, err := s1.Write([]byte("via-tcp")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(s1, buf[:7]); err != nil || string(buf[:7]) != "via-tcp" {
		t.Fatalf("TCP failover echo failed: %q %v", buf[:7], err)
	}
	_ = s1.Close()

	// 2. While inside backoff window, UDP open immediately routes over UoT in ~0ms.
	t0 := time.Now()
	p1, err := dual.OpenPacket(ctx, req)
	if err != nil {
		t.Fatalf("DualClient UoT failover failed: %v", err)
	}
	if time.Since(t0) > 200*time.Millisecond {
		t.Fatalf("DualClient backoff UoT stalled for %v", time.Since(t0))
	}
	if _, err := p1.WriteTo([]byte("via-uot"), nil); err != nil {
		t.Fatal(err)
	}
	n, _, err := p1.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "via-uot" {
		t.Fatalf("DualClient UoT echo failed: %q %v", buf[:n], err)
	}
	_ = p1.Close()

	// 3. Unblock UDP and wait for backoff to expire -> DualClient automatically promotes back to QUIC!
	blockUDP.Store(false)
	time.Sleep(450 * time.Millisecond)
	s2, err := dual.Open(ctx, req)
	if err != nil {
		t.Fatalf("DualClient QUIC recovery failed: %v", err)
	}
	if _, ok := s2.(*Stream); !ok {
		t.Fatalf("expected *Stream QUIC recovery after UDP unblocked, got %T", s2)
	}
	if dual.ActiveTransport() != "quic" {
		t.Fatalf("expected active transport quic after recovery, got %s", dual.ActiveTransport())
	}
	if _, err := s2.Write([]byte("via-quic")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(s2, buf[:8]); err != nil || string(buf[:8]) != "via-quic" {
		t.Fatalf("QUIC recovery echo failed: %q %v", buf[:8], err)
	}
	_ = s2.Close()

	// 4. Recovered QUIC link also carries 1200-byte QUIC Initial + 2400-byte stream-fallback datagrams.
	p2, err := dual.OpenPacket(ctx, req)
	if err != nil {
		t.Fatalf("DualClient QUIC datagram failed: %v", err)
	}
	if _, ok := p2.(*DatagramFlow); !ok {
		t.Fatalf("expected *DatagramFlow after QUIC recovery, got %T", p2)
	}
	big := bytes.Repeat([]byte{0x77}, 2400)
	if _, err := p2.WriteTo(big, nil); err != nil {
		t.Fatal(err)
	}
	bigRx := make([]byte, 4096)
	n, _, err = p2.ReadFrom(bigRx)
	if err != nil || !bytes.Equal(bigRx[:n], big) {
		t.Fatalf("QUIC stream-fallback datagram mismatch: %d %v", n, err)
	}
	_ = p2.Close()
}
