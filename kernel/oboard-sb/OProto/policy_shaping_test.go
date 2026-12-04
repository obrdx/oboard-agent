// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

func TestTargetPolicyMatchingAndPrivateGuard(t *testing.T) {
	allowTCP := true
	denyUDP := false
	policy, err := compileTargetPolicy(
		"",
		[]string{"*:*"},
		[]string{"169.254.169.254:*", "*.internal.test:*", "example.com:25"},
		false,
		&allowTCP,
		&denyUDP,
		"egress",
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{
		"1.1.1.1:443",
		"[2606:4700::1111]:443",
		"example.com:443",
		"sub.example.com:80",
	}
	for _, dst := range allowed {
		if !policy.AllowRequest(dst, false) {
			t.Fatalf("expected TCP target %q to be allowed", dst)
		}
		if policy.AllowRequest(dst, true) {
			t.Fatalf("expected UDP target %q to be denied by allow_udp=false", dst)
		}
	}
	denied := []string{
		"127.0.0.1:8080",
		"10.0.0.1:443",
		"172.16.5.4:80",
		"192.168.1.1:443",
		"100.64.0.1:443",
		"169.254.169.254:80",
		"[::1]:8080",
		"[fc00::1]:443",
		"[fe80::1]:443",
		"api.internal.test:443",
		"internal.test:443",
		"example.com:25",
	}
	for _, dst := range denied {
		if policy.AllowRequest(dst, false) {
			t.Fatalf("expected target %q to be denied", dst)
		}
	}

	cidrPolicy, err := compileTargetPolicy("", []string{"10.10.0.0/16:8000-8099", "2001:db8::/32:443", "*.svc.example:443"}, nil, false, nil, nil, "corp", time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if !cidrPolicy.AllowRequest("10.10.2.3:8080", false) || cidrPolicy.AllowRequest("10.10.2.3:8100", false) {
		t.Fatal("CIDR port range evaluation failed")
	}
	if !cidrPolicy.AllowRequest("[2001:db8::1]:443", true) || cidrPolicy.AllowRequest("[2001:db8::1]:80", true) {
		t.Fatal("IPv6 CIDR rule failed")
	}
	if !cidrPolicy.AllowRequest("a.b.svc.example:443", false) || cidrPolicy.AllowRequest("svc.example:80", false) {
		t.Fatal("wildcard domain rule failed")
	}

	expired, err := compileTargetPolicy("1.1.1.1:443", nil, nil, false, nil, nil, "", time.Now().Add(-time.Second).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if expired.AllowRequest("1.1.1.1:443", false) {
		t.Fatal("expired grant was allowed")
	}
}

func TestMultiTargetAndMultiRouteSharedMuxLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	p := PSKCredential{Handle: [8]byte{7}, Key: [16]byte{8}, ClientID: [16]byte{9}, ServerID: [16]byte{10}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{
		Credential:   EncodePSKCredential(p),
		Targets:      []string{"*.example.com:443", "127.0.0.1:18080"},
		DenyTargets:  []string{"blocked.example.com:*"},
		AllowPrivate: false,
		RouteTag:     "primary-route",
		Routes: []RoutePolicyEntry{{
			Route:        2,
			Grant:        20,
			RouteTag:     "secondary-route",
			Targets:      []string{"127.0.0.1:18081"},
			AllowPrivate: true,
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ServeTCP(ctx, ln, peers, func(_ context.Context, f *TCPFlow, r Request) {
			defer f.Close()
			if f.ConnHandshakeSuccess(nil) != nil {
				return
			}
			_, _ = f.Write([]byte(r.RouteTag + "|" + r.Target))
			_ = f.CloseWrite()
		})
	}()
	defer func() { cancel(); <-done }()
	client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	})
	defer client.Close()

	check := func(req Request, want string) *TCPLink {
		t.Helper()
		f, err := client.Open(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_ = f.SetDeadline(time.Now().Add(3 * time.Second))
		got, err := io.ReadAll(f)
		if err != nil || string(got) != want {
			t.Fatalf("req=%+v got=%q err=%v want=%q", req, got, err, want)
		}
		return f.link
	}

	l1 := check(Request{Route: 1, Grant: 2, HopLimit: 8, Target: "api.example.com:443"}, "primary-route|api.example.com:443")
	l2 := check(Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"}, "primary-route|127.0.0.1:18080")
	l3 := check(Request{Route: 2, Grant: 20, HopLimit: 8, Target: "127.0.0.1:18081"}, "secondary-route|127.0.0.1:18081")
	if l1 != l2 || l2 != l3 {
		t.Fatal("multi-target and multi-route flows did not share the same Mux link")
	}

	// Denied domain and private IP must fail without affecting the link.
	for _, req := range []Request{
		{Route: 1, Grant: 2, HopLimit: 8, Target: "blocked.example.com:443"},
		{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18081"},
		{Route: 2, Grant: 20, HopLimit: 8, Target: "api.example.com:443"},
	} {
		f, err := client.Open(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.SetDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 16)
		if n, err := f.Read(b); n != 0 || err == nil {
			t.Fatalf("denied request %+v was accepted", req)
		}
		_ = f.Close()
	}
	check(Request{Route: 1, Grant: 2, HopLimit: 8, Target: "ok.example.com:443"}, "primary-route|ok.example.com:443")
}

func TestTrafficShapingDynamicPaddingBudgetAndZeroCopy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := PSKCredential{Handle: [8]byte{11}, Key: [16]byte{12}, ClientID: [16]byte{13}, ServerID: [16]byte{14}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{
		Credential: EncodePSKCredential(p),
		Target:     "127.0.0.1:18080",
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"random", "bucket"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			shaping := &ShapingConfig{
				MinRecordSize:      4096,
				MaxRecordSize:      65400,
				PaddingMode:        mode,
				MaxPadBytes:        256,
				MaxOverheadPercent: 10,
				PacingMaxDelayMs:   2,
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = ServeTCPWithOptions(ctx, ln, peers, func(_ context.Context, f *TCPFlow, _ Request) {
					defer f.Close()
					if f.ConnHandshakeSuccess(nil) != nil {
						return
					}
					waiter, ok := f.CreateReadWaiter()
					if !ok {
						return
					}
					waiter.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: f.FrontHeadroom(), RearHeadroom: f.RearHeadroom()})
					for {
						chunk, err := waiter.WaitReadBuffer()
						if err != nil {
							_ = f.CloseWrite()
							return
						}
						if err := f.WriteBuffer(chunk); err != nil {
							return
						}
					}
				}, TCPServerOptions{Shaping: shaping})
			}()
			client := NewTCPClient(ctx, p, false, func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			})
			if err := client.SetShaping(shaping); err != nil {
				t.Fatal(err)
			}
			f, err := client.Open(ctx, Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"})
			if err != nil {
				t.Fatal(err)
			}
			_ = f.SetDeadline(time.Now().Add(6 * time.Second))

			// Mix small interactive chunks and large bulk chunks via WriteBuffer.
			var expected bytes.Buffer
			writeErr := make(chan error, 1)
			go func() {
				for i := range 20 {
					chunk := bytes.Repeat([]byte{byte('a' + i%26)}, 100+i*17)
					expected.Write(chunk)
					b := buf.NewSize(f.FrontHeadroom() + len(chunk) + f.RearHeadroom() + 256)
					b.Resize(f.FrontHeadroom(), 0)
					_, _ = b.Write(chunk)
					if err := f.WriteBuffer(b); err != nil {
						writeErr <- err
						return
					}
				}
				bulk := bytes.Repeat([]byte("0123456789abcdef"), 16384) // 256 KiB
				expected.Write(bulk)
				if _, err := f.Write(bulk); err != nil {
					writeErr <- err
					return
				}
				writeErr <- f.CloseWrite()
			}()

			got, err := io.ReadAll(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-writeErr; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, expected.Bytes()) {
				t.Fatalf("shaped echo mismatch: got %d bytes, want %d bytes", len(got), expected.Len())
			}
			stats := client.Stats()
			if stats.PayloadBytesSent != uint64(expected.Len()) {
				t.Fatalf("payload accounting mismatch: %d vs %d", stats.PayloadBytesSent, expected.Len())
			}
			if stats.PaddingBytesSent == 0 || stats.ShapedRecords == 0 {
				t.Fatalf("padding did not activate in %s mode: %+v", mode, stats)
			}
			maxBudget := uint64(shapingInitialPadBurst) + (stats.PayloadBytesSent*10)/100 + 256
			if stats.PaddingBytesSent > maxBudget {
				t.Fatalf("padding exceeded budget: padded=%d max=%d", stats.PaddingBytesSent, maxBudget)
			}
			_ = f.Close()
			_ = client.Close()
			_ = ln.Close()
			<-done
		})
	}
}

func TestNativeUDPPaddedPacketRoundTrip(t *testing.T) {
	root := [32]byte{1, 2, 3}
	params := nativeUDPParameters{reference: 1, receiveID: 42, clientSalt: [16]byte{4}, serverSalt: [16]byte{5}, senderRole: 0, wireLimit: udpMaximum}
	tx := newNativeUDPPacketKey(root, params)
	rx := newNativeUDPPacketKey(root, params)

	payload := []byte("hello padded udp")
	wire, err := tx.sealShaped(frame{kind: datagramFrame, id: 1, body: payload}, 64, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != nativeUDPOverhead+len(payload)+64 {
		t.Fatalf("unexpected padded UDP wire size %d", len(wire))
	}
	got, err := rx.open(wire)
	if err != nil || got.kind != datagramFrame || got.id != 1 || !bytes.Equal(got.body, payload) {
		t.Fatalf("padded UDP open failed: %+v %v", got, err)
	}
	if _, err := rx.open(wire); err == nil {
		t.Fatal("replayed padded UDP packet accepted")
	}
}

func TestManagedAuthorityZeroOnlineColdLinksAndClockRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	p := PSKCredential{Handle: [8]byte{21}, Key: [16]byte{22}, ClientID: [16]byte{23}, ServerID: [16]byte{24}, Route: 1, Grant: 2}
	handleHex := hex.EncodeToString(p.Handle[:])
	epochHex := hex.EncodeToString([]byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9})

	var syncCalls, epochCalls atomic.Int32
	var mu sync.Mutex
	coldEnabled := true

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req authorityRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Handle != handleHex {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if req.KnownSeq != 0 {
			// Hold long-poll until canceled or short timeout.
			select {
			case <-r.Context().Done():
				return
			case <-time.After(1500 * time.Millisecond):
			}
		}
		mu.Lock()
		enabled := coldEnabled
		mu.Unlock()
		resp := authorityResponse{Seq: 1, Cold0RTTEnabled: enabled, LeaseTTLMs: 15000}
		if enabled {
			resp.LinkEpoch = epochHex
		}
		if req.Operation == "sync" {
			syncCalls.Add(1)
		} else {
			epochCalls.Add(1)
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	rxAuth, err := NewManagedAuthority(&ManagedConfig{URL: srv.URL + "/api/v1/agent/oproto", Token: "rx", CAPEM: ca})
	if err != nil {
		t.Fatal(err)
	}
	txAuth, err := NewManagedAuthority(&ManagedConfig{URL: srv.URL + "/api/v1/agent/oproto", Token: "tx", CAPEM: ca})
	if err != nil {
		t.Fatal(err)
	}
	rxAuth.StartReceiver(ctx, [][8]byte{p.Handle})
	txAuth.start(ctx, p.Handle)

	deadline := time.Now().Add(2 * time.Second)
	for txAuth.currentEpoch() == ([16]byte{}) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if txAuth.currentEpoch() == ([16]byte{}) {
		t.Fatal("sender did not obtain cold epoch")
	}
	if err := rxAuth.verify(ctx, p.Handle); err != nil {
		t.Fatalf("receiver verify failed: %v", err)
	}

	beforeSync := syncCalls.Load()
	beforeEpoch := epochCalls.Load()
	// Verify 100 local challenge verifies and 100 unique cold 0-RTT admits perform ZERO Controller RPCs!
	epoch := txAuth.currentEpoch()
	now := time.Now().Unix()
	for i := range 100 {
		if err := rxAuth.verify(ctx, p.Handle); err != nil {
			t.Fatalf("local verify %d failed: %v", i, err)
		}
		var salt [16]byte
		salt[0] = byte(i + 1)
		if err := rxAuth.accept(ctx, coldReplayID{p.Handle, salt}, now, epoch); err != nil {
			t.Fatalf("local accept %d failed: %v", i, err)
		}
		// Immediate replay must fail locally.
		if err := rxAuth.accept(ctx, coldReplayID{p.Handle, salt}, now, epoch); err == nil {
			t.Fatalf("replay %d was accepted", i)
		}
	}
	if syncCalls.Load() != beforeSync || epochCalls.Load() != beforeEpoch {
		t.Fatalf("cold link operations triggered online Controller calls: sync %d->%d epoch %d->%d",
			beforeSync, syncCalls.Load(), beforeEpoch, epochCalls.Load())
	}

	// Simulate receiver wall-clock rollback: must immediately invalidate epoch and reject 0-RTT.
	rxAuth.mu.Lock()
	rxAuth.receivers[p.Handle].lastWall = time.Now().Add(time.Minute)
	rxAuth.mu.Unlock()
	if err := rxAuth.accept(ctx, coldReplayID{p.Handle, [16]byte{255}}, now, epoch); err == nil {
		t.Fatal("0-RTT accepted after local wall-clock rollback")
	}
}
