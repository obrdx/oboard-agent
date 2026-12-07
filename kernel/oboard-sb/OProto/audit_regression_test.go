// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagedAuthorityNoContentPreservesReplayTableAndDisablesProxy(t *testing.T) {
	var calls atomic.Int32
	epochBytes := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	epochHex := hex.EncodeToString(epochBytes[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(authorityResponse{
				Seq:             42,
				Cold0RTTEnabled: true,
				LinkEpoch:       epochHex,
				LeaseTTLMs:      15000,
			})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	auth, err := NewManagedAuthority(&ManagedConfig{
		URL:   srv.URL + "/api/v1/agent/oproto",
		Token: "test-token",
		CAPEM: string(caPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := auth.http.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("expected managed authority transport with Proxy == nil")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handle := [8]byte{0xaa, 0xbb, 0xcc, 0xdd}
	auth.StartReceiver(ctx, [][8]byte{handle})

	// Accept a cold 0-RTT token once ready (after initial 200 response).
	salt := [16]byte{9, 9, 9}
	id := coldReplayID{handle: handle, salt: salt}
	if err := auth.accept(ctx, id, time.Now().Unix(), epochBytes); err != nil {
		t.Fatalf("initial accept failed: %v", err)
	}

	// Wait until at least one HTTP 204 poll has completed.
	deadline := time.Now().Add(3 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatal("timed out waiting for HTTP 204 poll")
	}

	// Replaying the same salt MUST still be rejected (replay table not wiped by 204!).
	if err := auth.accept(ctx, id, time.Now().Unix(), epochBytes); err == nil {
		t.Fatal("HTTP 204 wiped cold 0-RTT anti-replay table and allowed replay")
	}
	// A fresh salt MUST still succeed (epoch and coldEnabled preserved across 204!).
	freshID := coldReplayID{handle: handle, salt: [16]byte{8, 8, 8}}
	if err := auth.accept(ctx, freshID, time.Now().Unix(), epochBytes); err != nil {
		t.Fatalf("HTTP 204 wiped valid epoch state: %v", err)
	}
}

func TestOProtoLogicalClockHandshakeAndPolicyExpiry(t *testing.T) {
	t.Cleanup(func() { SetTimeFunc(nil) })

	shifted := time.Date(2030, 6, 15, 12, 0, 0, 0, time.UTC)
	SetTimeFunc(func() time.Time { return shifted })

	plain := helloPlain(1, [16]byte{1}, make([]byte, 32))
	if !currentHelloTime(plain[4:12]) {
		t.Fatal("helloPlain/currentHelloTime did not honor SetTimeFunc logical clock")
	}

	allow := true
	pol, err := compileTargetPolicy("", []string{"*:*"}, nil, true, &allow, &allow, "u", shifted.Unix()+10)
	if err != nil {
		t.Fatal(err)
	}
	if !pol.AllowRequest("1.1.1.1:443", false) {
		t.Fatal("policy should allow before logical ExpiresAt")
	}
	SetTimeFunc(func() time.Time { return shifted.Add(20 * time.Second) })
	if pol.AllowRequest("1.1.1.1:443", false) {
		t.Fatal("policy did not expire against logical clock")
	}
}

func TestDatagramFlowAllowStreamFallbackAtomicConcurrent(t *testing.T) {
	f := &DatagramFlow{}
	f.allowStreamFallback.Store(true)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			f.allowStreamFallback.Store(i%2 == 0)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			_ = f.allowStreamFallback.Load()
		}
	}()
	wg.Wait()
}
