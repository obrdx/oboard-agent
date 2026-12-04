// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestShareURIDraftVector(t *testing.T) {
	const vector = "oproto://op1-aes128gcm:AQAAAAAAAAABAAECAwQFBgcICQoLDA0ODxEREREREREREREREREREREiIiIiIiIiIiIiIiIiIiIiAAAAAAAAAAEAAAAAAAAAAg@[2001:db8::1]:8443/?mux=off&udp-port=8444#IPv6%20Example"
	profile, err := ParseShareURI(vector)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Credential.Route != 1 || profile.Credential.Grant != 2 || profile.UDPPort != 8444 || profile.Name != "IPv6 Example" {
		t.Fatal("draft vector fields do not match")
	}
	if got, err := profile.ShareURI(); got != vector || err != nil {
		t.Fatal("canonical PSK vector did not round trip")
	}
	const mtls = "oproto://op1-mtls:MzMzMzMzMzMzMzMzMzMzMw@proxy.example:443/?grant=0000000000000002&route=0000000000000001&sid=22222222222222222222222222222222&transport=quic#Managed%20QUIC"
	p, err := ParseShareURI(mtls)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.ShareURI(); got != mtls || err != nil {
		t.Fatal("canonical mTLS vector did not round trip")
	}
	for _, bad := range []string{
		strings.Replace(vector, "mux=off", "mux=off&%6Dux=on", 1),
		strings.Replace(vector, "mux=off", "0rtt=1", 1),
		strings.Replace(vector, "mux=off", "transport=quic", 1),
		strings.Replace(vector, "AAg@", "AAh@", 1),
		strings.Replace(vector, ":8443/", ":65536/", 1),
		strings.Replace(vector, ":8443/", ":8443/private", 1),
		strings.Replace(vector, "[2001:db8::1]", "0x7f000001", 1),
	} {
		if _, err := ParseShareURI(bad); !errors.Is(err, ErrShareURI) {
			t.Fatal("invalid URI accepted")
		}
	}
}

func TestTCPHandshakeDirectionalRecordsAndRekey(t *testing.T) {
	p := PSKCredential{Handle: [8]byte{1}, Key: [16]byte{2}, ClientID: [16]byte{3}, ServerID: [16]byte{4}}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	type outcome struct {
		keys tcpKeys
		err  error
	}
	result := make(chan outcome, 1)
	go func() {
		keys, _, err := serverTCPHandshake(server, func(handle [8]byte) (PSKCredential, bool) { return p, handle == p.Handle })
		result <- outcome{keys, err}
	}()
	c, err := clientTCPHandshake(client, p)
	if err != nil {
		t.Fatal(err)
	}
	s := <-result
	if s.err != nil {
		t.Fatal(s.err)
	}
	if c.udp != s.keys.udp || c.sender.next != 1 || s.keys.receiver.next != 1 {
		t.Fatal("handshake did not bind directional keys and FINISH sequence")
	}
	var b bytes.Buffer
	if err := c.sender.sendRekey(&b); err != nil {
		t.Fatal(err)
	}
	msg, err := s.keys.receiver.unseal(&b)
	if err != nil {
		t.Fatal(err)
	}
	f, err := readFrame(bytes.NewReader(msg))
	if err != nil || f.kind != rekeyFrame {
		t.Fatal("bad REKEY")
	}
	if err := s.keys.receiver.receiveRekey(f); err != nil {
		t.Fatal(err)
	}
	if c.sender.epoch != 1 || s.keys.receiver.epoch != 1 || c.sender.next != 2 || s.keys.receiver.recordCount != 0 {
		t.Fatal("sequence or epoch accounting failed")
	}
	if err := c.sender.seal(&b, []byte("new epoch")); err != nil {
		t.Fatal(err)
	}
	ciphertext := bytes.Clone(b.Bytes())
	ciphertext[len(ciphertext)-1] ^= 1
	if _, err := s.keys.receiver.unseal(bytes.NewReader(ciphertext)); err == nil {
		t.Fatal("tampered AEAD accepted")
	}
	p2, err := s.keys.receiver.unseal(&b)
	if err != nil || string(p2) != "new epoch" {
		t.Fatal("new epoch could not decrypt")
	}
}

func TestQUICDatagramAndStreamSameLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverTLS, clientTLS, fp := testTLS(t)
	peer := Policy{Fingerprint: fp, Route: 1, Grant: 2, Target: "127.0.0.1:18080"}
	server, err := NewServer(serverTLS, []Policy{peer}, func(_ context.Context, flow *DatagramFlow, _ Request) {
		defer flow.Close()
		if flow.PacketConnHandshakeSuccess(nil) != nil {
			return
		}
		b := make([]byte, 4096)
		for {
			n, addr, err := flow.ReadFrom(b)
			if err != nil {
				return
			}
			if _, err := flow.WriteTo(b[:n], addr); err != nil {
				return
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	listener, err := server.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, listener, func(_ context.Context, flow *Stream, _ Request) {
			defer flow.Close()
			if flow.ConnHandshakeSuccess(nil) == nil {
				_, _ = io.Copy(flow, flow)
			}
		})
	}()
	defer func() { cancel(); <-done }()
	client, err := NewClient(clientTLS, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", socket.LocalAddr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request := Request{Route: 1, Grant: 2, HopLimit: 8, Target: peer.Target}
	udp, err := client.OpenDatagram(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
	defer udp.Close()
	tcp, err := client.Open(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	_ = tcp.SetDeadline(time.Now().Add(3 * time.Second))
	if udp.conn != tcp.link {
		t.Fatal("business streams and datagrams did not share the link")
	}
	for _, payload := range [][]byte{nil, []byte("one datagram"), bytes.Repeat([]byte{0xaa}, 1200), bytes.Repeat([]byte{0xbb}, quicDatagramPayload), bytes.Repeat([]byte{0xcc}, 2400)} {
		if n, err := udp.Write(payload); err != nil || n != len(payload) {
			t.Fatalf("datagram write len=%d: %d, %v", len(payload), n, err)
		}
		b := make([]byte, 4096)
		n, err := udp.Read(b)
		if err != nil || !bytes.Equal(payload, b[:n]) {
			t.Fatalf("datagram mismatch len=%d: %d, %v", len(payload), n, err)
		}
	}
	if _, err := udp.Write(make([]byte, quicDatagramFallbackMax+1)); err == nil {
		t.Fatal("oversize datagram above 65507 accepted")
	}
	if _, err := udp.WriteTo([]byte("wrong"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18081}); err == nil {
		t.Fatal("different destination accepted")
	}
	if err := udp.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := tcp.Write([]byte("still active")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 12)
	if _, err := io.ReadFull(tcp, b); err != nil || string(b) != "still active" {
		t.Fatalf("datagram close affected TCP: %q %v", b, err)
	}
}

func TestNativeTCPMuxAndUoT(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	p := PSKCredential{Handle: [8]byte{1}, Key: [16]byte{2}, ClientID: [16]byte{3}, ServerID: [16]byte{4}, Route: 1, Grant: 2}
	request := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ServeTCP(ctx, ln, map[[8]byte]TCPPeer{p.Handle: {Credential: p, Target: request.Target}}, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.IsDatagram() {
				if f.PacketConnHandshakeSuccess(nil) != nil {
					return
				}
				p := make([]byte, 65507)
				for {
					n, addr, err := f.ReadFrom(p)
					if err != nil {
						return
					}
					if _, err = f.WriteTo(p[:n], addr); err != nil {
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
	defer func() { cancel(); <-done }()
	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	})
	defer client.Close()
	open := func(r Request) *TCPFlow {
		f, err := client.Open(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.SetDeadline(time.Now().Add(4 * time.Second))
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	one, two := open(request), open(request)
	if one.link != two.link {
		t.Fatal("native flow failed to reuse the link")
	}
	payload := bytes.Repeat([]byte("abcd"), initialFlowCredit)
	wrote := make(chan error, 1)
	go func() {
		_, err := one.Write(payload)
		if err == nil {
			err = one.CloseWrite()
		}
		wrote <- err
	}()
	got, err := io.ReadAll(one)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("large stream echo size %d: %v", len(got), err)
	}
	if err = <-wrote; err != nil {
		t.Fatal(err)
	}
	bad := request
	bad.Grant++
	denied := open(bad)
	_, _ = denied.Write([]byte("optimistic data"))
	b := make([]byte, 65507)
	if n, err := denied.Read(b); n != 0 || err == nil {
		t.Fatal("denied native flow accepted")
	}
	packet, err := client.OpenPacket(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	_ = packet.SetDeadline(time.Now().Add(3 * time.Second))
	for _, payload := range [][]byte{nil, bytes.Repeat([]byte{9}, 65507)} {
		if _, err := packet.Write(payload); err != nil {
			t.Fatal(err)
		}
		n, err := packet.Read(b)
		if err != nil || !bytes.Equal(b[:n], payload) {
			t.Fatalf("UoT datagram mismatch: %d %v", n, err)
		}
	}
	if packet.link == two.link {
		t.Fatal("UoT did not isolate onto a dedicated TCP carrier while a TCP stream was active")
	}
	packet2, err := client.OpenPacket(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer packet2.Close()
	if packet2.link != packet.link {
		t.Fatal("second UoT flow did not reuse the dedicated UoT carrier")
	}
	if _, err := two.Write([]byte("alive")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(two, b[:5]); err != nil || string(b[:5]) != "alive" {
		t.Fatalf("native sibling flow failed: %v", err)
	}
}

type recordingHandshakeConn struct {
	net.Conn
	wire bytes.Buffer
}

func (c *recordingHandshakeConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	_, _ = c.wire.Write(p[:n])
	return n, err
}

func TestNativeChallengeBindsFINISHToServerHello(t *testing.T) {
	p := PSKCredential{Handle: [8]byte{1}, Key: [16]byte{2}, ClientID: [16]byte{3}, ServerID: [16]byte{4}}
	lookup := func(handle [8]byte) (PSKCredential, bool) { return p, handle == p.Handle }
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	recorded := &recordingHandshakeConn{Conn: client}
	done := make(chan error, 1)
	go func() { _, _, err := serverTCPHandshake(server, lookup); done <- err }()
	if _, err := clientTCPHandshake(recorded, p); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	client, server = net.Pipe()
	defer client.Close()
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	go func() { _, _, err := serverTCPHandshake(server, lookup); done <- err }()
	b := recorded.wire.Bytes()
	if _, err := client.Write(b[:clientHelloSize]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, make([]byte, serverHelloSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(b[clientHelloSize:]); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, errProtocol) {
		t.Fatal("stale FINISH did not fail the fresh challenge")
	}
}
