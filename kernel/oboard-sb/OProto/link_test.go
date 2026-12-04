// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func testTLS(t *testing.T) (*tls.Config, *tls.Config, string) {
	t.Helper()
	caKey, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	newLeaf := func(serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"oproto.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
	}
	server := newLeaf(2, x509.ExtKeyUsageServerAuth)
	client := newLeaf(3, x509.ExtKeyUsageClientAuth)
	fingerprint := sha256.Sum256(client.Certificate[0])
	return &tls.Config{Certificates: []tls.Certificate{server}, ClientCAs: pool},
		&tls.Config{Certificates: []tls.Certificate{client}, RootCAs: pool, ServerName: "oproto.test"}, hex.EncodeToString(fingerprint[:])
}

func TestAuthenticatedMux(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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
			_, _ = io.Copy(flow, flow)
			_ = flow.CloseWrite()
		})
	}()
	defer func() { cancel(); <-done }()
	dialer := net.Dialer{}
	client, err := NewClient(clientTLS, func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "udp", socket.LocalAddr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	openFlow := func(grant uint64) *Stream {
		flow, err := client.Open(ctx, Request{Route: 1, Grant: grant, HopLimit: 8, Target: peer.Target})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = flow.Close() })
		_ = flow.SetDeadline(time.Now().Add(5 * time.Second))
		return flow
	}
	first, second := openFlow(2), openFlow(2)
	if first.link != second.link || first.StreamID() == second.StreamID() {
		t.Fatal("streams did not multiplex on one Link")
	}
	check := func(f *Stream, p []byte) {
		t.Helper()
		if _, err := f.Write(p); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(p))
		if _, err := io.ReadFull(f, got); err != nil || !bytes.Equal(got, p) {
			t.Fatalf("echo mismatch: %q, %v", got, err)
		}
	}
	check(second, []byte("second stream sends before first"))
	check(first, []byte("first stream"))
	denied := openFlow(999)
	select {
	case accepted := <-denied.openResult:
		if accepted {
			t.Fatal("unrecognized Grant accepted")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	check(second, []byte("second survives denied flow"))
}
