// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
)

func TestWriteVectorisedNeverDropsAfterIdleResetAndCreditStall(t *testing.T) {
	origDelay := antiProbeMaxDelay
	antiProbeMaxDelay = 0
	defer func() { antiProbeMaxDelay = origDelay }()

	const totalSize = 4 << 20
	want := make([]byte, totalSize)
	for off := 0; off < totalSize; off += 8 {
		binary.BigEndian.PutUint64(want[off:off+8], uint64(off))
	}
	wantHash := sha256.Sum256(want)

	for _, tc := range []struct {
		name    string
		shaping *ShapingConfig
	}{
		{name: "off", shaping: nil},
		{name: "random_padding", shaping: &ShapingConfig{PaddingMode: "random", MaxPadBytes: 64}},
		{name: "bucket_padding", shaping: &ShapingConfig{PaddingMode: "bucket", MaxPadBytes: 64}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			targetLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer targetLn.Close()
			go func() {
				for {
					c, err := targetLn.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_, _ = conn.Write(want)
					}(c)
				}
			}()

			cred := PSKCredential{
				Handle: [8]byte{71}, Key: [16]byte{72}, ClientID: [16]byte{73}, ServerID: [16]byte{74},
				Route: 7, Grant: 9,
			}
			peers, err := ParseTCPPeers([]TCPPeerConfig{{
				Credential:   EncodePSKCredential(cred),
				Targets:      []string{"*:*"},
				AllowPrivate: true,
			}})
			if err != nil {
				t.Fatal(err)
			}
			srvLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer srvLn.Close()
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				_ = ServeTCPWithOptions(ctx, srvLn, peers, func(fctx context.Context, flow *TCPFlow, r Request) {
					defer flow.Close()
					dst, err := (&net.Dialer{}).DialContext(fctx, "tcp", r.Target)
					if err != nil {
						_ = flow.HandshakeFailure(err)
						return
					}
					defer dst.Close()
					if err := flow.ConnHandshakeSuccess(dst); err != nil {
						return
					}
					_ = bufio.CopyConn(fctx, flow, dst)
				}, TCPServerOptions{Shaping: tc.shaping})
			}()
			defer func() { cancel(); <-srvDone }()

			client := NewTCPClient(ctx, cred, false, func(dctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "tcp", srvLn.Addr().String())
			})
			defer client.Close()

			st, err := client.Open(ctx, Request{Route: cred.Route, Grant: cred.Grant, HopLimit: 8, Target: targetLn.Addr().String()})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()

			// Wait longer than shapingIdleReset (100ms) so the server hits initialFlowCredit
			// mid-WriteVectorised and resets maxDataPayload to minRecordSize (4088B).
			time.Sleep(150 * time.Millisecond)

			var got bytes.Buffer
			got.Grow(totalSize)
			tmp := make([]byte, 16384)
			for {
				n, err := st.Read(tmp)
				if n > 0 {
					got.Write(tmp[:n])
					if got.Len()%(300<<10) < 16384 {
						time.Sleep(110 * time.Millisecond)
					}
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("read failed at %d bytes: %v", got.Len(), err)
				}
			}
			if got.Len() != totalSize {
				t.Fatalf("got %d bytes, want %d bytes", got.Len(), totalSize)
			}
			if sha256.Sum256(got.Bytes()) != wantHash {
				t.Fatalf("payload hash mismatch after idle+credit stall")
			}
		})
	}
}

func TestWriteVectorisedDirectIdleFallbackNoDrop(t *testing.T) {
	origDelay := antiProbeMaxDelay
	antiProbeMaxDelay = 0
	defer func() { antiProbeMaxDelay = origDelay }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cred := PSKCredential{Handle: [8]byte{81}, Key: [16]byte{82}, ClientID: [16]byte{83}, ServerID: [16]byte{84}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(cred), Targets: []string{"*:*"}, AllowPrivate: true}})
	if err != nil {
		t.Fatal(err)
	}
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()

	const batchCount = 4
	const bufLen = 32768
	want := make([]byte, batchCount*bufLen)
	for off := 0; off < len(want); off += 8 {
		binary.BigEndian.PutUint64(want[off:off+8], uint64(off))
	}

	gotCh := make(chan []byte, 1)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCP(ctx, srvLn, peers, func(_ context.Context, flow *TCPFlow, _ Request) {
			defer flow.Close()
			if flow.ConnHandshakeSuccess(nil) != nil {
				return
			}
			data, _ := io.ReadAll(flow)
			gotCh <- data
		})
	}()
	defer func() { cancel(); <-srvDone }()

	client := NewTCPClient(ctx, cred, false, func(dctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(dctx, "tcp", srvLn.Addr().String())
	})
	defer client.Close()

	st, err := client.Open(ctx, Request{Route: cred.Route, Grant: cred.Grant, HopLimit: 8, Target: "127.0.0.1:9999"})
	if err != nil {
		t.Fatal(err)
	}
	// Prime lastWrite, then wait past shapingIdleReset so maxChunk drops to 4088 < bufLen (32768).
	if _, err := st.Write([]byte("head")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(shapingIdleReset + 30*time.Millisecond)

	buffers := make([]*buf.Buffer, batchCount)
	for i := 0; i < batchCount; i++ {
		b := buf.NewSize(recordFrontHeadroom + bufLen + recordRearHeadroom)
		b.Resize(recordFrontHeadroom, 0)
		_, _ = b.Write(want[i*bufLen : (i+1)*bufLen])
		buffers[i] = b
	}
	if err := st.WriteVectorised(buffers); err != nil {
		t.Fatalf("WriteVectorised failed: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got := <-gotCh
	expected := append([]byte("head"), want...)
	if !bytes.Equal(got, expected) {
		t.Fatalf("WriteVectorised idle fallback dropped/corrupted data: got %d bytes, want %d bytes", len(got), len(expected))
	}
}

func TestServerCancelsHandlerContextOnClientReset(t *testing.T) {
	origDelay := antiProbeMaxDelay
	antiProbeMaxDelay = 0
	defer func() { antiProbeMaxDelay = origDelay }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cred := PSKCredential{Handle: [8]byte{91}, Key: [16]byte{92}, ClientID: [16]byte{93}, ServerID: [16]byte{94}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(cred), Targets: []string{"*:*"}, AllowPrivate: true}})
	if err != nil {
		t.Fatal(err)
	}
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()

	started := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCP(ctx, srvLn, peers, func(fctx context.Context, flow *TCPFlow, _ Request) {
			defer flow.Close()
			started <- struct{}{}
			// Simulate a slow/blackhole outbound dial that respects fctx.
			<-fctx.Done()
			canceled <- struct{}{}
		})
	}()
	defer func() { cancel(); <-srvDone }()

	client := NewTCPClient(ctx, cred, false, func(dctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(dctx, "tcp", srvLn.Addr().String())
	})
	defer client.Close()

	st, err := client.Open(ctx, Request{Route: cred.Route, Grant: cred.Grant, HopLimit: 8, Target: "192.0.2.1:443"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("server handler did not start")
	}
	// Reset flow immediately; server handler context must cancel promptly instead of hanging.
	_ = st.Close()
	select {
	case <-canceled:
	case <-time.After(1 * time.Second):
		t.Fatal("server handler context was not cancelled after client flow reset")
	}
}

func TestConcurrentTCPAndNativeUDPRandomPaddingNoRace(t *testing.T) {
	origDelay := antiProbeMaxDelay
	antiProbeMaxDelay = 0
	defer func() { antiProbeMaxDelay = origDelay }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cred := PSKCredential{Handle: [8]byte{101}, Key: [16]byte{102}, ClientID: [16]byte{103}, ServerID: [16]byte{104}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(cred), Targets: []string{"*:*"}, AllowPrivate: true}})
	if err != nil {
		t.Fatal(err)
	}
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	udpSock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hub := NewNativeUDPHub(udpSock)
	defer hub.Close()

	shaping := &ShapingConfig{PaddingMode: "random", MaxPadBytes: 64}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCPWithOptions(ctx, tcpLn, peers, func(_ context.Context, flow *TCPFlow, _ Request) {
			defer flow.Close()
			if flow.IsDatagram() {
				if flow.PacketConnHandshakeSuccess(nil) != nil {
					return
				}
				p := make([]byte, 2048)
				for {
					n, addr, err := flow.ReadFrom(p)
					if err != nil {
						return
					}
					if _, err := flow.WriteTo(p[:n], addr); err != nil {
						return
					}
				}
			}
			if flow.ConnHandshakeSuccess(nil) != nil {
				return
			}
			_, _ = io.Copy(flow, flow)
		}, TCPServerOptions{Hub: hub, Shaping: shaping})
	}()
	defer func() { cancel(); <-srvDone }()

	client := NewTCPClient(ctx, cred, false,
		func(dctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, "tcp", tcpLn.Addr().String())
		},
		NativeUDPOptions{
			Dial: func(dctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "udp4", udpSock.LocalAddr().String())
			},
			Required: true,
		},
	)
	if err := client.SetShaping(shaping); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	udpFlow, err := client.OpenPacket(ctx, Request{Route: cred.Route, Grant: cred.Grant, HopLimit: 8, Target: "127.0.0.1:53"})
	if err != nil {
		t.Fatalf("OpenPacket native UDP failed: %v", err)
	}
	defer udpFlow.Close()
	tcpFlow, err := client.Open(ctx, Request{Route: cred.Route, Grant: cred.Grant, HopLimit: 8, Target: "127.0.0.1:80"})
	if err != nil {
		t.Fatalf("Open TCP failed: %v", err)
	}
	defer tcpFlow.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		msg := bytes.Repeat([]byte("A"), 512)
		reply := make([]byte, 512)
		for i := 0; i < 64; i++ {
			if _, err := tcpFlow.Write(msg); err != nil {
				t.Errorf("tcp write %d: %v", i, err)
				return
			}
			if _, err := io.ReadFull(tcpFlow, reply); err != nil {
				t.Errorf("tcp read %d: %v", i, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		msg := bytes.Repeat([]byte("U"), 200)
		reply := make([]byte, 1024)
		for i := 0; i < 64; i++ {
			if _, err := udpFlow.WriteTo(msg, nil); err != nil {
				t.Errorf("udp write %d: %v", i, err)
				return
			}
			_ = udpFlow.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := udpFlow.ReadFrom(reply)
			if err != nil || n != len(msg) {
				t.Errorf("udp read %d: n=%d err=%v", i, n, err)
				return
			}
		}
	}()
	wg.Wait()
}

func TestSmallFrameCoalescingBoundsChunkCount(t *testing.T) {
	l := &TCPLink{
		flows:      make(map[uint32]*TCPFlow),
		recvLimit:  initialLinkCredit,
		recvWindow: initialLinkCredit,
	}
	f := l.newFlow(1)

	const count = 2000
	want := make([]byte, count)
	for i := 0; i < count; i++ {
		want[i] = byte(i)
		b := buf.NewSize(recordFrontHeadroom + 1 + recordRearHeadroom)
		b.Resize(recordFrontHeadroom, 0)
		_ = b.WriteByte(byte(i))
		if !l.handleDataBuffer(1, b) {
			t.Fatalf("handleDataBuffer failed at %d", i)
		}
	}

	l.mu.Lock()
	chunkCount := f.chunkCountLocked()
	l.mu.Unlock()
	if chunkCount > 4 {
		t.Fatalf("expected small frames to coalesce into <= 4 chunks, got %d", chunkCount)
	}

	got := make([]byte, count)
	if _, err := io.ReadFull(f, got); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("coalesced stream bytes did not match")
	}
}

func TestMemoryProfileScalesWindows(t *testing.T) {
	defer SetMemoryProfile("standard")

	SetMemoryProfile("compact")
	compact := currentTCPMemoryLimits()
	if compact.initialFlowCredit != 512<<10 || compact.initialLinkCredit != 8<<20 || compact.readBufferSize != 64<<10 {
		t.Fatalf("unexpected compact limits: %+v", compact)
	}

	SetMemoryProfile("micro")
	micro := currentTCPMemoryLimits()
	if micro.initialFlowCredit < 65507 || micro.initialFlowCredit != 256<<10 || micro.readBufferSize != 32<<10 {
		t.Fatalf("unexpected micro limits: %+v", micro)
	}

	SetMemoryProfile("standard")
	std := currentTCPMemoryLimits()
	if std.initialFlowCredit != initialFlowCredit || std.initialLinkCredit != initialLinkCredit || std.readBufferSize != tcpReadBufferSize {
		t.Fatalf("unexpected standard limits: %+v", std)
	}
}

func TestPreAuthZeroByteEOFClosesPromptly(t *testing.T) {
	origDelay := antiProbeMaxDelay
	antiProbeMaxDelay = 2 * time.Second
	defer func() { antiProbeMaxDelay = origDelay }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cred := PSKCredential{Handle: [8]byte{111}, Key: [16]byte{112}, ClientID: [16]byte{113}, ServerID: [16]byte{114}, Route: 1, Grant: 2}
	peers, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(cred), Target: "127.0.0.1:8080"}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeTCP(ctx, ln, peers, func(_ context.Context, f *TCPFlow, _ Request) { _ = f.Close() })
	}()
	defer func() { cancel(); <-srvDone }()

	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	_ = c.(*net.TCPConn).CloseWrite()
	_, _ = io.ReadAll(c)
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("0-byte EOF healthcheck was delayed %v, expected immediate close", elapsed)
	}
}

// TestMultiHopAsyncRouterHandlerNeverPrematurelyCancelsFlowCtx verifies that when an
// intermediate OProto relay hands off a flow asynchronously (like sing-box RouteConnectionEx
// returning immediately while CopyConn runs in a background goroutine), flowCtx stays live
// until the flow closes so multi-hop ConnHandshakeSuccess delivers openOK and bulk streams complete.
func TestMultiHopAsyncRouterHandlerNeverPrematurelyCancelsFlowCtx(t *testing.T) {
	origDelay := antiProbeMaxDelay
	antiProbeMaxDelay = 0
	defer func() { antiProbeMaxDelay = origDelay }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const totalSize = 2 << 20
	want := make([]byte, totalSize)
	for off := 0; off < totalSize; off += 8 {
		binary.BigEndian.PutUint64(want[off:off+8], uint64(off))
	}
	wantHash := sha256.Sum256(want)

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write(want)
			}(c)
		}
	}()

	cred2 := PSKCredential{Handle: [8]byte{121}, Key: [16]byte{122}, ClientID: [16]byte{123}, ServerID: [16]byte{124}, Route: 2, Grant: 2}
	peers2, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(cred2), Targets: []string{"*:*"}, AllowPrivate: true}})
	if err != nil {
		t.Fatal(err)
	}
	hop2Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hop2Ln.Close()
	hop2Done := make(chan struct{})
	go func() {
		defer close(hop2Done)
		_ = ServeTCP(ctx, hop2Ln, peers2, func(fctx context.Context, flow *TCPFlow, r Request) {
			// Return immediately like sing-box RouteConnectionEx while relay runs in a goroutine!
			go func() {
				defer flow.Close()
				dst, err := (&net.Dialer{}).DialContext(fctx, "tcp", r.Target)
				if err != nil {
					_ = flow.HandshakeFailure(err)
					return
				}
				defer dst.Close()
				if err := flow.ConnHandshakeSuccess(dst); err != nil {
					return
				}
				_ = bufio.CopyConn(fctx, flow, dst)
			}()
		})
	}()
	defer func() { cancel(); <-hop2Done }()

	hop1Out := NewTCPClient(ctx, cred2, false, func(dctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(dctx, "tcp", hop2Ln.Addr().String())
	})
	defer hop1Out.Close()

	cred1 := PSKCredential{Handle: [8]byte{131}, Key: [16]byte{132}, ClientID: [16]byte{133}, ServerID: [16]byte{134}, Route: 1, Grant: 1}
	peers1, err := ParseTCPPeers([]TCPPeerConfig{{Credential: EncodePSKCredential(cred1), Targets: []string{"*:*"}, AllowPrivate: true}})
	if err != nil {
		t.Fatal(err)
	}
	hop1Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hop1Ln.Close()
	hop1Done := make(chan struct{})
	go func() {
		defer close(hop1Done)
		_ = ServeTCP(ctx, hop1Ln, peers1, func(fctx context.Context, flow *TCPFlow, r Request) {
			// Return immediately like sing-box RouteConnectionEx!
			go func() {
				defer flow.Close()
				next, err := hop1Out.Open(fctx, Request{Route: cred2.Route, Grant: cred2.Grant, HopLimit: r.HopLimit - 1, Target: r.Target})
				if err != nil {
					_ = flow.HandshakeFailure(err)
					return
				}
				defer next.Close()
				if err := flow.ConnHandshakeSuccess(next); err != nil {
					return
				}
				_ = bufio.CopyConn(fctx, flow, next)
			}()
		})
	}()
	defer func() { cancel(); <-hop1Done }()

	client := NewTCPClient(ctx, cred1, false, func(dctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(dctx, "tcp", hop1Ln.Addr().String())
	})
	defer client.Close()

	st, err := client.Open(ctx, Request{Route: cred1.Route, Grant: cred1.Grant, HopLimit: 8, Target: targetLn.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("2-hop async handler read failed: %v", err)
	}
	if len(got) != totalSize || sha256.Sum256(got) != wantHash {
		t.Fatalf("2-hop async handler payload mismatch: got %d want %d", len(got), totalSize)
	}
}
