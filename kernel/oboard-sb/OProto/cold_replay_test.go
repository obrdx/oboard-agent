// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestColdTCPExecutesOnlyAfterAuthorityAccept(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var admitted atomic.Bool
	epoch := [16]byte{9}
	p := PSKCredential{Handle: [8]byte{1}, Key: [16]byte{2}, ClientID: [16]byte{3}, ServerID: [16]byte{4}, Route: 1, Grant: 2}
	req := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"}
	early, err := makeEarlyOpen(req, []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	received := make(chan *TCPLink, 1)
	failed := make(chan error, 1)
	go func() {
		k, _, err := negotiateTCPServer(server, func(handle [8]byte) (PSKCredential, bool) { return p, handle == p.Handle },
			func(_ PSKCredential, _ coldReplayID, _ int64, gotEpoch [16]byte, got Request) error {
				if gotEpoch != epoch || got != req || !admitted.CompareAndSwap(false, true) {
					return errColdReplayDisabled
				}
				return nil
			})
		if err != nil {
			failed <- err
			return
		}
		l, err := startTCPLink(ctx, server, k, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if !admitted.Load() {
				failed <- errors.New("target handler ran before authority acceptance")
				return
			}
			if err := f.ConnHandshakeSuccess(nil); err != nil {
				failed <- err
				return
			}
			data := make([]byte, 5)
			if _, err := io.ReadFull(f, data); err != nil {
				failed <- err
				return
			}
			_, _ = f.Write(data)
			_ = f.CloseWrite()
		}, func(r Request) bool { return r == req }, nil, netip.AddrPort{}, false)
		if err != nil {
			failed <- err
			return
		}
		received <- l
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
	select {
	case remote := <-received:
		defer remote.Close()
	case err := <-failed:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	l.mu.Lock()
	f := l.flows[1]
	l.mu.Unlock()
	_ = f.SetDeadline(time.Now().Add(2 * time.Second))
	out := make([]byte, 5)
	if _, err := io.ReadFull(f, out); err != nil || string(out) != "first" {
		t.Fatalf("early bytes: %q %v", out, err)
	}
}
