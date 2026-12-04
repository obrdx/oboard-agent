// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	protocol "github.com/OboardProject/oboard-agent/kernel/oboard-sb/OProto"
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/boxnet/protocol/direct"
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/boxnet/protocol/socks"
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/runtimeuser"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxService "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	dnsLocal "github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func TestFullConeUDPOutboundSingleSessionAndLazyOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Spin up two distinct UDP responder endpoints (S1 and S2) to verify EIM + EIF (Full Cone / NAT 1).
	t1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer t1.Close()
	t2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer t2.Close()

	serveResponder := func(sock net.PacketConn, tag string) {
		var b [2048]byte
		for {
			n, addr, err := sock.ReadFrom(b[:])
			if err != nil {
				return
			}
			msg := string(b[:n])
			if msg == "CHANGE_PORT" && tag == "t1" {
				_, _ = t2.WriteTo([]byte("t2:unsolicited:"+addr.String()), addr)
				continue
			}
			_, _ = sock.WriteTo([]byte(tag+":"+msg+":"+addr.String()), addr)
		}
	}
	go serveResponder(t1, "t1")
	go serveResponder(t2, "t2")

	p := protocol.PSKCredential{Handle: [8]byte{31}, Key: [16]byte{32}, ClientID: [16]byte{33}, ServerID: [16]byte{34}, Route: 1, Grant: 2}
	peers, err := protocol.ParseTCPPeers([]protocol.TCPPeerConfig{{
		Credential:   protocol.EncodePSKCredential(p),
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
	udpSock, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	hub := protocol.NewNativeUDPHub(udpSock)
	defer hub.Close()

	var openedFlows atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = protocol.ServeTCP(ctx, ln, peers, func(ctx context.Context, flow *protocol.TCPFlow, r protocol.Request) {
			defer flow.Close()
			if !flow.IsDatagram() || !flow.HasPacketAddr() {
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
			go func() {
				var buf [2048]byte
				for {
					n, src, err := exitSock.ReadFrom(buf[:])
					if err != nil {
						_ = flow.Close()
						return
					}
					if _, err := flow.WriteTo(buf[:n], src); err != nil {
						return
					}
				}
			}()
			var buf [2048]byte
			for {
				n, dst, err := flow.ReadFrom(buf[:])
				if err != nil {
					return
				}
				if _, err := exitSock.WriteTo(buf[:n], dst); err != nil {
					return
				}
			}
		}, hub)
	}()
	defer func() { cancel(); <-done }()

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	client := protocol.NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", ln.Addr().String())
	}, protocol.NativeUDPOptions{
		Dial: func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "udp", ln.Addr().String())
		},
		Required: true,
	})
	defer client.Close()

	o := &out{tcp: client, route: p.Route, grant: p.Grant}

	for _, tc := range []struct {
		name string
		init M.Socksaddr
	}{
		{name: "eager_initial_destination", init: M.ParseSocksaddr(t1.LocalAddr().String())},
		{name: "lazy_unspecified_destination", init: M.Socksaddr{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := openedFlows.Load()
			pc, err := o.ListenPacket(ctx, tc.init)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			_ = pc.SetDeadline(time.Now().Add(5 * time.Second))

			buf := make([]byte, 256)
			// 1. Send to t1 and observe exit mapped port.
			if _, err := pc.WriteTo([]byte("one"), t1.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			n, from1, err := pc.ReadFrom(buf)
			if err != nil || from1.String() != t1.LocalAddr().String() || !strings.HasPrefix(string(buf[:n]), "t1:one:") {
				t.Fatalf("first target reply: %q from=%v err=%v", buf[:n], from1, err)
			}
			obs1 := strings.TrimPrefix(string(buf[:n]), "t1:one:")

			// 2. Send to t2 on SAME PacketConn -> must share the exact same exit port (EIM) and flow count!
			if _, err := pc.WriteTo([]byte("two"), t2.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			n, from2, err := pc.ReadFrom(buf)
			if err != nil || from2.String() != t2.LocalAddr().String() || !strings.HasPrefix(string(buf[:n]), "t2:two:") {
				t.Fatalf("second target reply: %q from=%v err=%v", buf[:n], from2, err)
			}
			obs2 := strings.TrimPrefix(string(buf[:n]), "t2:two:")
			if obs1 != obs2 {
				t.Fatalf("expected EIM (same exit port), got t1=%s t2=%s", obs1, obs2)
			}

			// 3. Unsolicited reply from t2 after sending CHANGE_PORT to t1 (EIF / Full Cone).
			if _, err := pc.WriteTo([]byte("CHANGE_PORT"), t1.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			n, fromUnsol, err := pc.ReadFrom(buf)
			if err != nil || fromUnsol.String() != t2.LocalAddr().String() || string(buf[:n]) != "t2:unsolicited:"+obs1 {
				t.Fatalf("unsolicited Full Cone reply mismatch: %q from=%v err=%v", buf[:n], fromUnsol, err)
			}

			// 4. Original t1 destination remains healthy on the exact same mapped port.
			if _, err := pc.WriteTo([]byte("again"), t1.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			n, fromAgain, err := pc.ReadFrom(buf)
			if err != nil || !bytes.Equal(buf[:n], []byte("t1:again:"+obs1)) || fromAgain.String() != t1.LocalAddr().String() {
				t.Fatalf("post-unsolicited reply mismatch: %q from=%v err=%v", buf[:n], fromAgain, err)
			}

			if delta := openedFlows.Load() - before; delta != 1 {
				t.Fatalf("expected exactly 1 OProto flow opened, got %d", delta)
			}
		})
	}
}

func TestOutboundAdapterQuicModeRejectsUDP443OnUoT(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := protocol.PSKCredential{Handle: [8]byte{61}, Key: [16]byte{62}, ClientID: [16]byte{63}, ServerID: [16]byte{64}, Route: 1, Grant: 2}
	client := protocol.NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return nil, net.ErrClosed
	})
	defer client.Close()
	if err := client.SetQuicMode(protocol.QuicModeRejectOnUoT); err != nil {
		t.Fatal(err)
	}
	o := &out{tcp: client, quicMode: protocol.QuicModeRejectOnUoT, route: p.Route, grant: p.Grant}
	if _, err := o.ListenPacket(ctx, M.ParseSocksaddr("1.1.1.1:443")); err == nil {
		t.Fatal("expected UDP/443 rejection on UoT-only outbound under reject_on_uot")
	}
	if _, err := o.DialContext(ctx, "udp", M.ParseSocksaddr("1.1.1.1:443")); err == nil {
		t.Fatal("expected DialContext UDP/443 rejection on UoT-only outbound under reject_on_uot")
	}
}

func newTestBox(t *testing.T, ctx context.Context, rawConfig map[string]any) *box.Box {
	t.Helper()
	inbounds := inbound.NewRegistry()
	socks.RegisterInbound(inbounds)
	RegisterInbound(inbounds)
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	RegisterOutbound(outbounds)

	dnsTransports := dns.NewTransportRegistry()
	dnsLocal.RegisterTransport(dnsTransports)
	bctx := box.Context(ctx, inbounds, outbounds, endpoint.NewRegistry(), dnsTransports, boxService.NewRegistry(), certificate.NewRegistry())
	encoded, err := json.Marshal(rawConfig)
	if err != nil {
		t.Fatal(err)
	}
	var opts option.Options
	if err := opts.UnmarshalJSONContext(bctx, encoded); err != nil {
		t.Fatalf("unmarshal test box config: %v", err)
	}
	instance, err := box.New(box.Options{Context: bctx, Options: opts})
	if err != nil {
		t.Fatalf("create test box: %v", err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		t.Fatalf("start test box: %v", err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance
}

func reserveTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func encodeSocks5UDP(addr *net.UDPAddr, payload []byte) []byte {
	ip4 := addr.IP.To4()
	out := make([]byte, 10+len(payload))
	out[3] = 1
	copy(out[4:8], ip4)
	binary.BigEndian.PutUint16(out[8:10], uint16(addr.Port))
	copy(out[10:], payload)
	return out
}

func decodeSocks5UDP(data []byte) (*net.UDPAddr, []byte, bool) {
	if len(data) < 10 || data[3] != 1 {
		return nil, nil, false
	}
	ip := net.IPv4(data[4], data[5], data[6], data[7])
	port := int(binary.BigEndian.Uint16(data[8:10]))
	return &net.UDPAddr{IP: ip, Port: port}, data[10:], true
}

// TestMultiHopOProtoChainPreservesFullConeNAT1 builds a real 3-node sing-box chain:
// Client (SOCKS5 UDP) -> Node A (OProto Native UDP) -> Node B (OProto UoT) -> Node C (direct) -> S1/S2
// and proves end-to-end Full Cone NAT (NAT 1: EIM + EIF) across mixed multi-hop OProto links.
func TestMultiHopOProtoChainPreservesFullConeNAT1(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	s1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	s2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	serveStun := func(sock net.PacketConn, tag string) {
		buf := make([]byte, 4096)
		for {
			n, addr, err := sock.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := string(buf[:n])
			if msg == "CHANGE_PORT" && tag == "S1" {
				_, _ = s2.WriteTo([]byte("S2_UNSOLICITED|"+addr.String()), addr)
				continue
			}
			_, _ = sock.WriteTo([]byte(tag+"|"+addr.String()), addr)
		}
	}
	go serveStun(s1, "S1")
	go serveStun(s2, "S2")

	credAB := protocol.EncodePSKCredential(protocol.PSKCredential{
		Handle: [8]byte{81}, Key: [16]byte{82}, ClientID: [16]byte{83}, ServerID: [16]byte{84}, Route: 101, Grant: 201,
	})
	credBC := protocol.EncodePSKCredential(protocol.PSKCredential{
		Handle: [8]byte{91}, Key: [16]byte{92}, ClientID: [16]byte{93}, ServerID: [16]byte{94}, Route: 102, Grant: 202,
	})

	portC := reserveTCPPort(t)
	portB := reserveTCPPort(t)
	socksPort := reserveTCPPort(t)

	// Node C (Exit): OProto TCP+UoT inbound -> direct outbound
	newTestBox(t, ctx, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type":        "oproto",
			"tag":         "in-c",
			"transport":   "tcp",
			"listen":      "127.0.0.1",
			"listen_port": portC,
			"native_udp":  false,
			"tcp_peers": []any{map[string]any{
				"credential":    credBC,
				"targets":       []string{"*:*"},
				"allow_private": true,
				"route_tag":     "hop-bc",
			}},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})

	// Node B (Relay): OProto TCP+NativeUDP inbound -> OProto UoT outbound to Node C
	newTestBox(t, ctx, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type":        "oproto",
			"tag":         "in-b",
			"transport":   "tcp",
			"listen":      "127.0.0.1",
			"listen_port": portB,
			"native_udp":  true,
			"tcp_peers": []any{map[string]any{
				"credential":    credAB,
				"targets":       []string{"*:*"},
				"allow_private": true,
				"route_tag":     "hop-ab",
			}},
		}},
		"outbounds": []any{map[string]any{
			"type":        "oproto",
			"tag":         "out-bc",
			"transport":   "tcp",
			"server":      "127.0.0.1",
			"server_port": portC,
			"credential":  credBC,
			"udp":         "uot",
		}},
	})

	// Node A (Entry): SOCKS5 inbound -> OProto NativeUDP outbound to Node B
	newTestBox(t, ctx, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type":        "socks",
			"tag":         "socks-a",
			"listen":      "127.0.0.1",
			"listen_port": socksPort,
		}},
		"outbounds": []any{map[string]any{
			"type":        "oproto",
			"tag":         "out-ab",
			"transport":   "tcp",
			"server":      "127.0.0.1",
			"server_port": portB,
			"credential":  credAB,
			"udp":         "native",
		}},
	})

	// SOCKS5 UDP ASSOCIATE handshake against Node A.
	ctrl, err := net.DialTimeout("tcp", M.SocksaddrFrom(M.ParseAddr("127.0.0.1"), socksPort).String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := ctrl.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(ctrl, greet[:]); err != nil || greet != [2]byte{5, 0} {
		t.Fatalf("socks5 greeting failed: %v %v", greet, err)
	}
	if _, err := ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var assoc [10]byte
	if _, err := io.ReadFull(ctrl, assoc[:]); err != nil || assoc[1] != 0 {
		t.Fatalf("socks5 udp associate failed: %v %v", assoc, err)
	}
	relayPort := int(binary.BigEndian.Uint16(assoc[8:10]))
	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort}

	udpClient, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpClient.Close()
	_ = udpClient.SetDeadline(time.Now().Add(8 * time.Second))

	s1Addr := s1.LocalAddr().(*net.UDPAddr)
	s2Addr := s2.LocalAddr().(*net.UDPAddr)
	buf := make([]byte, 4096)

	// 1. EIM check across 2 OProto hops: S1 and S2 must see the exact same exit port on Node C.
	if _, err := udpClient.WriteToUDP(encodeSocks5UDP(s1Addr, []byte("MAP")), relayAddr); err != nil {
		t.Fatal(err)
	}
	n, _, err := udpClient.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("S1 read: %v", err)
	}
	src1, body1, ok := decodeSocks5UDP(buf[:n])
	if !ok || src1.String() != s1Addr.String() || !strings.HasPrefix(string(body1), "S1|") {
		t.Fatalf("unexpected S1 reply: src=%v body=%q", src1, body1)
	}
	obs1 := strings.TrimPrefix(string(body1), "S1|")

	if _, err := udpClient.WriteToUDP(encodeSocks5UDP(s2Addr, []byte("MAP")), relayAddr); err != nil {
		t.Fatal(err)
	}
	n, _, err = udpClient.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("S2 read: %v", err)
	}
	src2, body2, ok := decodeSocks5UDP(buf[:n])
	if !ok || src2.String() != s2Addr.String() || !strings.HasPrefix(string(body2), "S2|") {
		t.Fatalf("unexpected S2 reply: src=%v body=%q", src2, body2)
	}
	obs2 := strings.TrimPrefix(string(body2), "S2|")
	if obs1 != obs2 {
		t.Fatalf("multi-hop chain broke EIM: S1 saw %s, S2 saw %s", obs1, obs2)
	}

	// 2. EIF / Full Cone check across 2 OProto hops: unsolicited packet from S2 arrives with exact src=S2.
	if _, err := udpClient.WriteToUDP(encodeSocks5UDP(s1Addr, []byte("CHANGE_PORT")), relayAddr); err != nil {
		t.Fatal(err)
	}
	n, _, err = udpClient.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("multi-hop unsolicited read failed: %v", err)
	}
	srcUnsol, bodyUnsol, ok := decodeSocks5UDP(buf[:n])
	if !ok || srcUnsol.String() != s2Addr.String() || string(bodyUnsol) != "S2_UNSOLICITED|"+obs1 {
		t.Fatalf("multi-hop unsolicited reply mismatch: src=%v body=%q (want src=%s obs=%s)", srcUnsol, bodyUnsol, s2Addr, obs1)
	}

	// 3. Flow stays alive on the exact same exit port after unsolicited cross-port packet.
	if _, err := udpClient.WriteToUDP(encodeSocks5UDP(s1Addr, []byte("MAP")), relayAddr); err != nil {
		t.Fatal(err)
	}
	n, _, err = udpClient.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("post-unsolicited multi-hop read failed: %v", err)
	}
	srcAfter, bodyAfter, ok := decodeSocks5UDP(buf[:n])
	if !ok || srcAfter.String() != s1Addr.String() || string(bodyAfter) != "S1|"+obs1 {
		t.Fatalf("post-unsolicited multi-hop reply mismatch: src=%v body=%q", srcAfter, bodyAfter)
	}
}

func TestOProtoInboundRuntimeUsersHotUpdateAndDiagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	port := reserveTCPPort(t)
	credA := protocol.EncodePSKCredential(protocol.PSKCredential{
		Handle: [8]byte{41}, Key: [16]byte{42}, ClientID: [16]byte{43}, ServerID: [16]byte{44}, Route: 1, Grant: 2,
	})
	credB := protocol.EncodePSKCredential(protocol.PSKCredential{
		Handle: [8]byte{51}, Key: [16]byte{52}, ClientID: [16]byte{53}, ServerID: [16]byte{54}, Route: 1, Grant: 2,
	})

	// Server starts with managed_users=true and empty tcp_peers.
	srvBox := newTestBox(t, ctx, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type":          "oproto",
			"tag":           "op-managed",
			"transport":     "tcp",
			"listen":        "127.0.0.1",
			"listen_port":   port,
			"native_udp":    true,
			"managed_users": true,
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})

	rawIn, ok := srvBox.Inbound().Get("op-managed")
	if !ok {
		t.Fatal("missing op-managed inbound")
	}
	ruIn, ok := rawIn.(runtimeuser.Inbound)
	if !ok || ruIn.RuntimeUsersCapability() != runtimeuser.CapabilityOProto {
		t.Fatalf("expected runtimeuser.CapabilityOProto, got ok=%v cap=%q", ok, ruIn.RuntimeUsersCapability())
	}

	// Install user A dynamically without restarting sing-box.
	if err := ruIn.UpdateRuntimeUsers([]runtimeuser.Spec{{Name: "alice", Password: credA}}); err != nil {
		t.Fatalf("install alice: %v", err)
	}

	cliBoxA := newTestBox(t, ctx, map[string]any{
		"log": map[string]any{"level": "error"},
		"outbounds": []any{map[string]any{
			"type":        "oproto",
			"tag":         "out-a",
			"transport":   "tcp",
			"server":      "127.0.0.1",
			"server_port": port,
			"credential":  credA,
			"udp":         "auto",
			"max_links":   2,
		}},
	})
	cliBoxB := newTestBox(t, ctx, map[string]any{
		"log": map[string]any{"level": "error"},
		"outbounds": []any{map[string]any{
			"type":        "oproto",
			"tag":         "out-b",
			"transport":   "tcp",
			"server":      "127.0.0.1",
			"server_port": port,
			"credential":  credB,
			"udp":         "uot",
		}},
	})

	outA, _ := cliBoxA.Outbound().Outbound("out-a")
	outB, _ := cliBoxB.Outbound().Outbound("out-b")

	cA, err := outA.DialContext(ctx, "tcp", M.ParseSocksaddr(echo.Addr().String()))
	if err != nil {
		t.Fatalf("alice dial failed: %v", err)
	}
	if _, err := cA.Write([]byte("ping-a")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(cA, got); err != nil || string(got) != "ping-a" {
		t.Fatalf("alice echo: %q %v", got, err)
	}

	// Verify live diagnostics snapshot on both server and client boxes.
	srvDiag := CollectDiagnostics(srvBox)
	if len(srvDiag.Inbounds) != 1 || !srvDiag.Inbounds[0].ManagedUsers || srvDiag.Inbounds[0].PeerCount != 1 || srvDiag.Inbounds[0].ActiveLinks != 1 {
		t.Fatalf("unexpected server diagnostics: %+v", srvDiag.Inbounds)
	}
	cliDiag := CollectDiagnostics(cliBoxA)
	if len(cliDiag.Outbounds) != 1 || cliDiag.Outbounds[0].ActiveLinks != 1 || cliDiag.Outbounds[0].MaxLinks != 2 {
		t.Fatalf("unexpected client diagnostics: %+v", cliDiag.Outbounds)
	}

	// Hot-add bob while retaining alice -> alice keeps working, bob connects immediately!
	if err := ruIn.UpdateRuntimeUsers([]runtimeuser.Spec{
		{Name: "alice", Password: credA},
		{Name: "bob", Password: credB},
	}); err != nil {
		t.Fatalf("install alice+bob: %v", err)
	}
	cB, err := outB.DialContext(ctx, "tcp", M.ParseSocksaddr(echo.Addr().String()))
	if err != nil {
		t.Fatalf("bob dial failed after hot-add: %v", err)
	}
	defer cB.Close()
	if _, err := cB.Write([]byte("ping-b")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(cB, got); err != nil || string(got) != "ping-b" {
		t.Fatalf("bob echo: %q %v", got, err)
	}

	// Hot-remove alice -> alice's existing connection must close immediately while bob stays alive.
	if err := ruIn.UpdateRuntimeUsers([]runtimeuser.Spec{{Name: "bob", Password: credB}}); err != nil {
		t.Fatalf("remove alice: %v", err)
	}
	_ = cA.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := cA.Read(got); err == nil {
		t.Fatal("expected revoked alice connection to fail")
	}
	_ = cA.Close()

	if _, err := cB.Write([]byte("stillb")); err != nil {
		t.Fatalf("bob failed after alice revocation: %v", err)
	}
	if _, err := io.ReadFull(cB, got); err != nil || string(got) != "stillb" {
		t.Fatalf("bob post-revoke echo: %q %v", got, err)
	}
	_ = cB.Close()

	// CloseIdleConnections should close idle links cleanly.
	if closer, ok := outB.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	cliDiagB := CollectDiagnostics(cliBoxB)
	if len(cliDiagB.Outbounds) != 1 || cliDiagB.Outbounds[0].ActiveLinks != 0 {
		t.Fatalf("expected 0 active links after CloseIdleConnections, got %+v", cliDiagB.Outbounds)
	}
}
