// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestQUICServerFirstTarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverTLS, clientTLS, fingerprint := testTLS(t)
	peer := Policy{Fingerprint: fingerprint, Route: 1, Grant: 2, Target: "127.0.0.1:18080"}
	server, err := NewServer(serverTLS, []Policy{peer})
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
			if flow.ConnHandshakeSuccess(nil) != nil {
				return
			}
			if _, err := flow.Write([]byte("greeting")); err != nil {
				return
			}
			_, _ = io.Copy(flow, flow)
			_ = flow.CloseWrite()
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
	flow, err := client.Open(ctx, Request{Route: 1, Grant: 2, HopLimit: 8, Target: peer.Target})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	_ = flow.SetDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 8)
	if _, err = io.ReadFull(flow, b); err != nil || string(b) != "greeting" {
		t.Fatalf("server-first payload: %q %v", b, err)
	}
	if _, err = flow.Write([]byte{0, 1, 2}); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(flow, b[:3]); err != nil || b[0] != 0 || b[1] != 1 || b[2] != 2 {
		t.Fatalf("application bytes differ: %v %v", b[:3], err)
	}
}

func TestMTLSMissingLocalProfile(t *testing.T) {
	profile, err := ParseShareURI("oproto://op1-mtls:MzMzMzMzMzMzMzMzMzMzMw@proxy.example:443/?grant=0000000000000002&route=0000000000000001&sid=22222222222222222222222222222222&transport=quic")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = profile.ResolveCertificate(nil); !errors.Is(err, ErrCertificateProfileNotFound) {
		t.Fatal(err)
	}
	p := map[string]CertificateProfile{"MzMzMzMzMzMzMzMzMzMzMw": {ServerName: "proxy.example", ServerID: "11111111111111111111111111111111"}}
	if _, err = profile.ResolveCertificate(p); err == nil {
		t.Fatal("unexpected match")
	}
	identity, _ := url.Parse("urn:oboard:oproto:node:22222222222222222222222222222222")
	cert := &x509.Certificate{URIs: []*url.URL{identity}}
	verified := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
	if err = verifyNodeIdentity(verified, "22222222222222222222222222222222"); err != nil {
		t.Fatal(err)
	}
	if err = verifyNodeIdentity(verified, "11111111111111111111111111111111"); err == nil {
		t.Fatal("incorrect verified identity accepted")
	}
	verified.VerifiedChains = nil
	if err = verifyNodeIdentity(verified, "22222222222222222222222222222222"); err == nil {
		t.Fatal("unverified certificate accepted")
	}
}
