// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	protocol "github.com/OboardProject/oboard-agent/kernel/oboard-sb/OProto"
	M "github.com/sagernet/sing/common/metadata"
)

func TestMultiDestinationUDPOutboundSharesSingleMuxLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// Spin up two distinct UDP echo targets.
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
	serveEcho := func(sock net.PacketConn, tag string) {
		var b [2048]byte
		for {
			n, addr, err := sock.ReadFrom(b[:])
			if err != nil {
				return
			}
			_, _ = sock.WriteTo(append([]byte(tag+":"), b[:n]...), addr)
		}
	}
	go serveEcho(t1, "t1")
	go serveEcho(t2, "t2")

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

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = protocol.ServeTCP(ctx, ln, peers, func(ctx context.Context, flow *protocol.TCPFlow, r protocol.Request) {
			defer flow.Close()
			if !flow.IsDatagram() {
				return
			}
			upstream, err := (&net.Dialer{}).DialContext(ctx, "udp", r.Target)
			if err != nil {
				_ = flow.HandshakeFailure(err)
				return
			}
			defer upstream.Close()
			if flow.PacketConnHandshakeSuccess(nil) != nil {
				return
			}
			go func() {
				var buf [2048]byte
				for {
					n, err := upstream.Read(buf[:])
					if err != nil {
						_ = flow.Close()
						return
					}
					if _, err := flow.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			var buf [2048]byte
			for {
				n, err := flow.Read(buf[:])
				if err != nil {
					return
				}
				if _, err := upstream.Write(buf[:n]); err != nil {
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
	pc, err := o.ListenPacket(ctx, M.ParseSocksaddr(t1.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))

	// First target (direct single-flow fast path).
	if _, err := pc.WriteTo([]byte("one"), t1.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "t1:one" || from.String() != t1.LocalAddr().String() {
		t.Fatalf("first target reply: %q from=%v err=%v", buf[:n], from, err)
	}

	// Second target on the SAME PacketConn transparently promotes to multi-flow mux!
	if _, err := pc.WriteTo([]byte("two"), t2.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n, from, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "t2:two" || from.String() != t2.LocalAddr().String() {
		t.Fatalf("second target reply: %q from=%v err=%v", buf[:n], from, err)
	}

	// First target continues working after promotion.
	if _, err := pc.WriteTo([]byte("again"), t1.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n, from, err = pc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], []byte("t1:again")) || from.String() != t1.LocalAddr().String() {
		t.Fatalf("first target after promotion: %q from=%v err=%v", buf[:n], from, err)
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
