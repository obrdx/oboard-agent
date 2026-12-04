// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestNativeUDPLinkProbeAndRotate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	socket, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	hub := NewNativeUDPHub(socket)
	defer hub.Close()
	p := PSKCredential{Handle: [8]byte{1}, Key: [16]byte{2}, ClientID: [16]byte{3}, ServerID: [16]byte{4}, Route: 1, Grant: 2}
	request := Request{Route: 1, Grant: 2, HopLimit: 8, Target: "127.0.0.1:18080"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ServeTCP(ctx, ln, map[[8]byte]TCPPeer{p.Handle: {Credential: p, Target: request.Target}}, func(_ context.Context, f *TCPFlow, _ Request) {
			defer f.Close()
			if f.PacketConnHandshakeSuccess(nil) != nil {
				return
			}
			buf := make([]byte, 1500)
			for {
				n, err := f.Read(buf)
				if err != nil {
					return
				}
				if _, err := f.Write(buf[:n]); err != nil {
					return
				}
			}
		}, hub)
	}()
	defer func() { cancel(); <-done }()
	dial := func(network string) func(context.Context) (net.Conn, error) {
		return func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		}
	}
	client := NewTCPClient(ctx, p, false, dial("tcp"), NativeUDPOptions{Dial: dial("udp"), Required: true})
	defer client.Close()
	flow, err := client.OpenPacket(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if !flow.native {
		t.Fatal("delivery silently fell back to UoT")
	}
	defer flow.Close()
	_ = flow.SetDeadline(time.Now().Add(8 * time.Second))
	echo := func(message string) {
		t.Helper()
		if _, err := flow.Write([]byte(message)); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 1400)
		n, err := flow.Read(out)
		if err != nil || string(out[:n]) != message {
			t.Fatalf("UDP echo: %q %v", out[:n], err)
		}
	}
	echo("validated native UDP")
	u := flow.link.nativeUDP
	for u.limit() < 1240-nativeUDPOverhead {
		select {
		case <-ctx.Done():
			t.Fatal("padded MTU probe did not confirm a 1200-byte business payload")
		case <-time.After(50 * time.Millisecond):
		}
	}
	u.mu.Lock()
	original := u.active
	if original.localSize < udpBase || !original.pathVerified {
		t.Error("validated baseline missing")
	}
	original.created = time.Now().Add(-26 * time.Minute)
	u.mu.Unlock()
	for {
		u.mu.Lock()
		rotated := u.active != nil && u.active != original && u.old == original
		u.mu.Unlock()
		if rotated {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(errors.New("replacement was not installed before the deadline"))
		case <-time.After(50 * time.Millisecond):
		}
	}
	echo("same flow after rotation")
}

func TestNativeUDPQueueBoundsAndWakesOnlyItsFlow(t *testing.T) {
	link := &TCPLink{flows: make(map[uint32]*TCPFlow), changed: make(chan struct{})}
	first, second := link.newFlow(1), link.newFlow(3)
	for _, flow := range []*TCPFlow{first, second} {
		flow.packet, flow.native, flow.packetReady = true, true, true
		flow.packetLimit = 1192
		flow.packetWake = make(chan struct{}, 1)
	}
	body := make([]byte, 1024)
	for range nativeQueuePackets + 1 {
		link.receiveNativeUDP(frame{datagramFrame, first.id, body})
	}
	if len(first.packets) != nativeQueuePackets || link.nativeQueued != nativeQueueFlowBytes {
		t.Fatalf("unexpected native queue: packets=%d bytes=%d", len(first.packets), link.nativeQueued)
	}
	select {
	case <-first.packetWake:
	default:
		t.Fatal("receiving flow was not woken")
	}
	select {
	case <-second.packetWake:
		t.Fatal("receiving a packet woke an unrelated flow")
	case <-link.changed:
		t.Fatal("receiving a packet woke every flow on the link")
	default:
	}
	if n, err := first.Read(body); err != nil || n != len(body) {
		t.Fatalf("read queued packet: %d %v", n, err)
	}
	select {
	case <-first.packetWake:
	default:
		t.Fatal("a remaining packet did not wake the next reader")
	}
	first.discardLocked()
	first.discardLocked()
	if first.packetBytes != 0 || link.nativeQueued != 0 {
		t.Fatalf("aborted flow retained native packet credit: %d", link.nativeQueued)
	}
}
