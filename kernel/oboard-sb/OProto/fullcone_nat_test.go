// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type stunSimPair struct {
	s1, s2, s3 net.PacketConn
	s3Hits     atomic.Int32
}

func startStunSimPair(t *testing.T) *stunSimPair {
	t.Helper()
	s1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = s1.Close()
		t.Fatal(err)
	}
	s3, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = s1.Close()
		_ = s2.Close()
		t.Fatal(err)
	}
	pair := &stunSimPair{s1: s1, s2: s2, s3: s3}
	serve := func(sock net.PacketConn, tag string, countHit bool) {
		buf := make([]byte, 65535)
		for {
			n, addr, err := sock.ReadFrom(buf)
			if err != nil {
				return
			}
			if countHit {
				pair.s3Hits.Add(1)
			}
			msg := string(buf[:n])
			switch {
			case msg == "MAP":
				_, _ = sock.WriteTo([]byte(tag+"|OBS="+addr.String()), addr)
			case msg == "CHANGE_PORT" && tag == "S1":
				// Unsolicited cross-port reply from S2 directly to the observed mapped exit socket.
				_, _ = s2.WriteTo([]byte("S2_UNSOLICITED|OBS="+addr.String()), addr)
			case strings.HasPrefix(msg, "ECHO:"):
				_, _ = sock.WriteTo(append([]byte(tag+":"), buf[:n]...), addr)
			default:
				_, _ = sock.WriteTo(buf[:n], addr)
			}
		}
	}
	go serve(s1, "S1", false)
	go serve(s2, "S2", false)
	go serve(s3, "S3", true)
	t.Cleanup(func() {
		_ = s1.Close()
		_ = s2.Close()
		_ = s3.Close()
	})
	return pair
}

func bridgeUnconnectedUDP(flow net.PacketConn, exitSock net.PacketConn) {
	go func() {
		b := make([]byte, 65535)
		for {
			n, src, err := exitSock.ReadFrom(b)
			if err != nil {
				_ = flow.Close()
				return
			}
			if _, err := flow.WriteTo(b[:n], src); err != nil {
				_ = exitSock.Close()
				return
			}
		}
	}()
	b := make([]byte, 65535)
	for {
		n, dst, err := flow.ReadFrom(b)
		if err != nil {
			_ = exitSock.Close()
			return
		}
		if _, err := exitSock.WriteTo(b[:n], dst); err != nil {
			_ = flow.Close()
			return
		}
	}
}

func verifyFullConeNATFlow(t *testing.T, flow net.PacketConn, pair *stunSimPair, checkOversize bool) {
	t.Helper()
	_ = flow.SetDeadline(time.Now().Add(8 * time.Second))
	rx := make([]byte, 65535)

	// 1. Mapping Test (EIM): send to S1 and S2 on the SAME flow; both must observe the exact same exit port.
	if _, err := flow.WriteTo([]byte("MAP"), pair.s1.LocalAddr()); err != nil {
		t.Fatalf("MAP S1 write: %v", err)
	}
	n, from1, err := flow.ReadFrom(rx)
	if err != nil {
		t.Fatalf("MAP S1 read: %v", err)
	}
	if from1.String() != pair.s1.LocalAddr().String() {
		t.Fatalf("MAP S1 from=%s, want %s", from1, pair.s1.LocalAddr())
	}
	_, obs1, ok := strings.Cut(string(rx[:n]), "|OBS=")
	if !ok {
		t.Fatalf("unexpected MAP S1 payload %q", rx[:n])
	}

	if _, err := flow.WriteTo([]byte("MAP"), pair.s2.LocalAddr()); err != nil {
		t.Fatalf("MAP S2 write: %v", err)
	}
	n, from2, err := flow.ReadFrom(rx)
	if err != nil {
		t.Fatalf("MAP S2 read: %v", err)
	}
	if from2.String() != pair.s2.LocalAddr().String() {
		t.Fatalf("MAP S2 from=%s, want %s", from2, pair.s2.LocalAddr())
	}
	_, obs2, ok := strings.Cut(string(rx[:n]), "|OBS=")
	if !ok {
		t.Fatalf("unexpected MAP S2 payload %q", rx[:n])
	}
	if obs1 != obs2 {
		t.Fatalf("mapping is NOT Endpoint-Independent: S1 saw %s, S2 saw %s", obs1, obs2)
	}

	// 2. Filtering Test (EIF / Full Cone): request unsolicited reply from S2 to the mapped exit port.
	if _, err := flow.WriteTo([]byte("CHANGE_PORT"), pair.s1.LocalAddr()); err != nil {
		t.Fatalf("CHANGE_PORT write: %v", err)
	}
	n, fromUnsol, err := flow.ReadFrom(rx)
	if err != nil {
		t.Fatalf("CHANGE_PORT unsolicited read failed: %v", err)
	}
	if fromUnsol.String() != pair.s2.LocalAddr().String() {
		t.Fatalf("unsolicited packet src=%s, want S2=%s", fromUnsol, pair.s2.LocalAddr())
	}
	if !strings.HasPrefix(string(rx[:n]), "S2_UNSOLICITED|OBS="+obs1) {
		t.Fatalf("unexpected unsolicited reply %q (want obs=%s)", rx[:n], obs1)
	}

	// 3. Per-packet TargetPolicy enforcement: S3 is explicitly denied; packet must be dropped without killing the flow.
	beforeHits := pair.s3Hits.Load()
	if _, err := flow.WriteTo([]byte("ECHO:blocked"), pair.s3.LocalAddr()); err != nil {
		t.Fatalf("write to denied target unexpectedly errored on client: %v", err)
	}
	// Follow immediately with an authorized packet to S1; S1 must still respond on the SAME exit port and S3 must stay untouched.
	if _, err := flow.WriteTo([]byte("MAP"), pair.s1.LocalAddr()); err != nil {
		t.Fatalf("post-deny MAP S1 write: %v", err)
	}
	n, fromAfter, err := flow.ReadFrom(rx)
	if err != nil {
		t.Fatalf("post-deny MAP S1 read failed (flow died!): %v", err)
	}
	if fromAfter.String() != pair.s1.LocalAddr().String() || string(rx[:n]) != "S1|OBS="+obs1 {
		t.Fatalf("post-deny reply %q from=%s, want S1|OBS=%s", rx[:n], fromAfter, obs1)
	}
	if pair.s3Hits.Load() != beforeHits {
		t.Fatalf("denied target S3 received %d packets!", pair.s3Hits.Load()-beforeHits)
	}

	// 4. Optional oversize packet (2048 B) over fallback path must also preserve addr and same exit socket.
	if checkOversize {
		big := append([]byte("ECHO:"), bytes.Repeat([]byte{'Q'}, 2043)...)
		if _, err := flow.WriteTo(big, pair.s2.LocalAddr()); err != nil {
			t.Fatalf("oversize write failed: %v", err)
		}
		n, fromBig, err := flow.ReadFrom(rx)
		if err != nil {
			t.Fatalf("oversize read failed: %v", err)
		}
		if fromBig.String() != pair.s2.LocalAddr().String() || !bytes.Equal(rx[:n], append([]byte("S2:"), big...)) {
			t.Fatalf("oversize reply mismatch: len=%d from=%s", n, fromBig)
		}
	}
}

func TestFullConeNATNativeUDPAutoAndUoT(t *testing.T) {
	modes := []struct {
		name          string
		enableNative  bool
		required      bool
		checkOversize bool
		checkQUICInit bool
	}{
		{name: "native_strict", enableNative: true, required: true, checkOversize: false, checkQUICInit: true},
		{name: "native_auto_fallback", enableNative: true, required: false, checkOversize: true, checkQUICInit: true},
		{name: "pure_uot", enableNative: false, required: false, checkOversize: true, checkQUICInit: false},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			pair := startStunSimPair(t)

			p := PSKCredential{Handle: [8]byte{71}, Key: [16]byte{72}, ClientID: [16]byte{73}, ServerID: [16]byte{74}, Route: 11, Grant: 22}
			peers, err := ParseTCPPeers([]TCPPeerConfig{{
				Credential:   EncodePSKCredential(p),
				Targets:      []string{"*:*"},
				DenyTargets:  []string{pair.s3.LocalAddr().String()},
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

			var hub *NativeUDPHub
			if tc.enableNative {
				udpSock, err := net.ListenPacket("udp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				hub = NewNativeUDPHub(udpSock)
				defer hub.Close()
			}

			var openedFlows atomic.Int32
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = ServeTCP(ctx, ln, peers, func(ctx context.Context, flow *TCPFlow, r Request) {
					defer flow.Close()
					if !flow.IsDatagram() || !flow.HasPacketAddr() {
						t.Errorf("expected Full Cone PacketAddr datagram flow")
						return
					}
					openedFlows.Add(1)
					exitSock, err := net.ListenPacket("udp", "127.0.0.1:0")
					if err != nil {
						_ = flow.HandshakeFailure(err)
						return
					}
					defer exitSock.Close()
					if flow.PacketConnHandshakeSuccess(exitSock) != nil {
						return
					}
					bridgeUnconnectedUDP(flow, exitSock)
				}, hub)
			}()
			defer func() { cancel(); <-done }()

			dialer := &net.Dialer{Timeout: 3 * time.Second}
			var udpOpts NativeUDPOptions
			if tc.enableNative {
				udpOpts = NativeUDPOptions{
					Dial: func(ctx context.Context) (net.Conn, error) {
						return dialer.DialContext(ctx, "udp", ln.Addr().String())
					},
					Required: tc.required,
				}
			}
			client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", ln.Addr().String())
			}, udpOpts)
			defer client.Close()

			flow, err := client.OpenPacket(ctx, Request{
				Route: p.Route, Grant: p.Grant, HopLimit: 8,
				Target: pair.s1.LocalAddr().String(), PacketAddr: true,
			})
			if err != nil {
				t.Fatalf("OpenPacket: %v", err)
			}
			defer flow.Close()

			verifyFullConeNATFlow(t, flow, pair, tc.checkOversize)

			// Verify 1200-byte RFC 9000 inner QUIC Initial + IPv4 PacketAddr fits in Native UDP without falling back to TCP.
			if tc.checkQUICInit {
				flow.link.mu.Lock()
				tcpBefore := flow.sendBytes
				flow.link.mu.Unlock()

				quicInit := bytes.Repeat([]byte{0xc3}, 1200)
				if _, err := flow.WriteTo(quicInit, pair.s1.LocalAddr()); err != nil {
					t.Fatalf("1200-byte Full Cone native UDP write failed: %v", err)
				}
				rx := make([]byte, 4096)
				n, from, err := flow.ReadFrom(rx)
				if err != nil || from.String() != pair.s1.LocalAddr().String() || !bytes.Equal(rx[:n], quicInit) {
					t.Fatalf("1200-byte Full Cone native UDP echo mismatch: n=%d from=%v err=%v", n, from, err)
				}
				flow.link.mu.Lock()
				tcpAfter := flow.sendBytes
				flow.link.mu.Unlock()
				if tcpAfter != tcpBefore {
					t.Fatalf("1200-byte Full Cone native UDP packet spilled to TCP UoT (sendBytes %d -> %d)", tcpBefore, tcpAfter)
				}
			}

			if got := openedFlows.Load(); got != 1 {
				t.Fatalf("expected exactly 1 server UDP flow for full association, got %d", got)
			}
		})
	}
}

func TestFullConeNATQUICDatagramAndUniFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pair := startStunSimPair(t)

	serverTLS, clientTLS, fp := testTLS(t)
	peer := Policy{
		Fingerprint:  fp,
		Route:        15,
		Grant:        25,
		Targets:      []string{"*:*"},
		DenyTargets:  []string{pair.s3.LocalAddr().String()},
		AllowPrivate: true,
	}

	var openedFlows atomic.Int32
	server, err := NewServer(serverTLS, []Policy{peer}, func(ctx context.Context, flow *DatagramFlow, r Request) {
		defer flow.Close()
		if !flow.HasPacketAddr() {
			t.Errorf("expected Full Cone PacketAddr QUIC datagram flow")
			return
		}
		openedFlows.Add(1)
		exitSock, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			_ = flow.HandshakeFailure(err)
			return
		}
		defer exitSock.Close()
		if flow.PacketConnHandshakeSuccess(exitSock) != nil {
			return
		}
		bridgeUnconnectedUDP(flow, exitSock)
	})
	if err != nil {
		t.Fatal(err)
	}
	sock, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := server.Listen(sock)
	if err != nil {
		_ = sock.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, ln, func(_ context.Context, s *Stream, _ Request) { _ = s.Close() })
	}()
	defer func() { cancel(); _ = ln.Close(); <-done }()

	client, err := NewClient(clientTLS, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", sock.LocalAddr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	flow, err := client.OpenDatagram(ctx, Request{
		Route: peer.Route, Grant: peer.Grant, HopLimit: 8,
		Target: pair.s1.LocalAddr().String(), PacketAddr: true,
	})
	if err != nil {
		t.Fatalf("OpenDatagram: %v", err)
	}
	defer flow.Close()

	verifyFullConeNATFlow(t, flow, pair, true)
	if got := openedFlows.Load(); got != 1 {
		t.Fatalf("expected exactly 1 QUIC server UDP flow, got %d", got)
	}
}

func TestPacketAddrWireCodecAndValidation(t *testing.T) {
	// IPv4 fast path (7-byte header) + zero-length payload.
	v4Addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 3478}
	wireV4, err := encodePacketBody(v4Addr, "", nil)
	if err != nil || len(wireV4) != 7 || wireV4[0] != 1 {
		t.Fatalf("unexpected IPv4 wire encoding: len=%d err=%v", len(wireV4), err)
	}
	gotAddr, canonical, payload, err := decodePacketBody(wireV4, true)
	if err != nil || canonical != "198.51.100.7:3478" || gotAddr.String() != "198.51.100.7:3478" || len(payload) != 0 {
		t.Fatalf("IPv4 decode mismatch: addr=%v canonical=%q payload=%q err=%v", gotAddr, canonical, payload, err)
	}

	// IPv6 fast path (19-byte header).
	v6IP := netip.MustParseAddr("2001:db8::42")
	v6Addr := &net.UDPAddr{IP: v6IP.AsSlice(), Port: 5353}
	wireV6, err := encodePacketBody(v6Addr, "", []byte("v6-data"))
	if err != nil || len(wireV6) != 19+7 || wireV6[0] != 4 {
		t.Fatalf("unexpected IPv6 wire encoding: len=%d err=%v", len(wireV6), err)
	}
	gotAddr, canonical, payload, err = decodePacketBody(wireV6, true)
	if err != nil || canonical != "[2001:db8::42]:5353" || gotAddr.String() != "[2001:db8::42]:5353" || string(payload) != "v6-data" {
		t.Fatalf("IPv6 decode mismatch: addr=%v canonical=%q payload=%q err=%v", gotAddr, canonical, payload, err)
	}

	// IPv4-mapped IPv6 in ATYP=4 must unmap cleanly so IPv4 deny/private policies cannot be bypassed.
	mappedWire := make([]byte, 19+2)
	mappedWire[0] = 4
	mappedWire[11], mappedWire[12] = 0xff, 0xff
	mappedWire[13], mappedWire[14], mappedWire[15], mappedWire[16] = 127, 0, 0, 1
	mappedWire[17], mappedWire[18] = 0, 53
	copy(mappedWire[19:], "hi")
	gotAddr, canonical, payload, err = decodePacketBody(mappedWire, true)
	if err != nil || canonical != "127.0.0.1:53" || gotAddr.String() != "127.0.0.1:53" || string(payload) != "hi" {
		t.Fatalf("IPv4-mapped IPv6 did not unmap cleanly: addr=%v canonical=%q payload=%q err=%v", gotAddr, canonical, payload, err)
	}

	// Domain ATYP=3 round trip.
	wireDomain, err := encodePacketBody(packetAddress("STUN.Example.COM:19302"), "", []byte("dns"))
	if err != nil || wireDomain[0] != 3 {
		t.Fatalf("domain encode failed: err=%v", err)
	}
	gotAddr, canonical, payload, err = decodePacketBody(wireDomain, true)
	if err != nil || canonical != "stun.example.com:19302" || gotAddr.String() != "stun.example.com:19302" || string(payload) != "dns" {
		t.Fatalf("domain decode mismatch: addr=%v canonical=%q payload=%q err=%v", gotAddr, canonical, payload, err)
	}

	// Reject PacketAddr on TCP/QUIC STREAM and reject unknown OPEN flag bits.
	if _, err := openBody(Request{Route: 1, Grant: 2, HopLimit: 8, Target: "1.1.1.1:443", PacketAddr: true}, 4); err == nil {
		t.Fatal("expected openBody to reject PacketAddr on stream")
	}
	if _, err := nativeOpen(Request{Route: 1, Grant: 2, HopLimit: 8, Target: "1.1.1.1:443", PacketAddr: true}, false, false, false); err == nil {
		t.Fatal("expected nativeOpen to reject PacketAddr on TCP stream")
	}
	goodDatagram, err := nativeOpen(Request{Route: 1, Grant: 2, HopLimit: 8, Target: "1.1.1.1:53", PacketAddr: true}, true, true, true)
	if err != nil {
		t.Fatal(err)
	}
	parsedReq, _, err := parseNativeOpen(goodDatagram)
	if err != nil || !parsedReq.PacketAddr {
		t.Fatalf("expected PacketAddr=true from parseNativeOpen, got %+v err=%v", parsedReq, err)
	}
	badFlags := bytes.Clone(goodDatagram)
	badFlags[19] = 0x02
	if _, _, err := parseNativeOpen(badFlags); err == nil {
		t.Fatal("expected parseNativeOpen to reject unknown flag bits")
	}
	badQuicFlags, err := openBody(Request{Route: 1, Grant: 2, HopLimit: 8, Target: "1.1.1.1:53", PacketAddr: true}, 0)
	if err != nil {
		t.Fatal(err)
	}
	badQuicFlags[19] = 0x03
	if _, _, _, err := parseOpen(badQuicFlags); err == nil {
		t.Fatal("expected parseOpen to reject unknown flag bits")
	}
}
