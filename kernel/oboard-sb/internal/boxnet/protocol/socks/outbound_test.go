// SPDX-License-Identifier: GPL-3.0-or-later

package socks

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func startMockNoUDPSocks5(t *testing.T, udpAttempts *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				// Drain request address + port.
				switch req[3] {
				case 0x01:
					var skip [6]byte
					_, _ = io.ReadFull(conn, skip[:])
				case 0x04:
					var skip [18]byte
					_, _ = io.ReadFull(conn, skip[:])
				case 0x03:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					skip := make([]byte, int(l[0])+2)
					_, _ = io.ReadFull(conn, skip)
				}
				if req[1] == 0x03 {
					udpAttempts.Add(1)
					// RFC 1928 reply 0x07: Command not supported.
					_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				// CONNECT succeeds with echo.
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSocks5OutboundCode7CircuitBreaksUDPAndNetworkTCPNeverDialsUDP(t *testing.T) {
	var attempts atomic.Int32
	addr := startMockNoUDPSocks5(t, &attempts)
	ap := M.ParseSocksaddr(addr)
	logger := log.NewNOPFactory().NewLogger("socks-test")

	// 1. Default SOCKS5 (TCP+UDP): first UDP attempt receives code=7, trips cooldown;
	// subsequent UDP attempts fail fast locally without re-dialing the SOCKS5 server,
	// while TCP CONNECT continues working normally.
	out, err := NewOutbound(context.Background(), nil, logger, "socks-fxxk", OutboundOptions{
		SOCKSOutboundOptions: option.SOCKSOutboundOptions{
			ServerOptions: option.ServerOptions{Server: ap.AddrString(), ServerPort: ap.Port},
			Version:       "5",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		start := time.Now()
		_, uerr := out.ListenPacket(context.Background(), M.ParseSocksaddr("1.1.1.1:443"))
		if !errors.Is(uerr, ErrUDPUnsupported) {
			t.Fatalf("attempt %d: want ErrUDPUnsupported, got %v", i, uerr)
		}
		if i > 0 && time.Since(start) > 10*time.Millisecond {
			t.Fatalf("attempt %d was not fast-rejected: took %v", i, time.Since(start))
		}
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("SOCKS5 UDP ASSOCIATE dialed %d times, want exactly 1 (circuit-broken)", got)
	}
	// TCP still succeeds cleanly.
	tc, err := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
	if err != nil {
		t.Fatalf("TCP CONNECT failed after UDP code=7: %v", err)
	}
	_, _ = tc.Write([]byte("ok"))
	var reply [2]byte
	if _, err := io.ReadFull(tc, reply[:]); err != nil || string(reply[:]) != "ok" {
		t.Fatalf("TCP echo = %q err=%v", reply[:], err)
	}
	_ = tc.Close()

	// 2. Explicit network="tcp": zero UDP ASSOCIATE dials ever reach the SOCKS5 server.
	attempts.Store(0)
	tcpOnly, err := NewOutbound(context.Background(), nil, logger, "socks-tcp-only", OutboundOptions{
		SOCKSOutboundOptions: option.SOCKSOutboundOptions{
			ServerOptions: option.ServerOptions{Server: ap.AddrString(), ServerPort: ap.Port},
			Version:       "5",
			Network:       option.NetworkList(N.NetworkTCP),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tcpOnly.ListenPacket(context.Background(), M.ParseSocksaddr("1.1.1.1:443")); !errors.Is(err, ErrUDPUnsupported) {
		t.Fatalf("tcp-only ListenPacket err = %v, want ErrUDPUnsupported", err)
	}
	if got := attempts.Load(); got != 0 {
		t.Fatalf("tcp-only SOCKS5 dialed UDP ASSOCIATE %d times, want 0", got)
	}
}
