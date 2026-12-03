// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestNativeUDPPacketAuthenticationAndReplay(t *testing.T) {
	root := [32]byte{9}
	p := nativeUDPParameters{reference: 1, receiveID: 44, clientSalt: [16]byte{1}, serverSalt: [16]byte{2}, wireLimit: 1400}
	tx, rx := newNativeUDPPacketKey(root, p), newNativeUDPPacketKey(root, p)
	first, err := tx.seal(frame{datagramFrame, 1, []byte("first")})
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(first)
	binary.BigEndian.PutUint64(bad[8:], 8096)
	if _, err = rx.open(bad); err == nil {
		t.Fatal("unauthenticated high sequence accepted")
	}
	second, err := tx.seal(frame{datagramFrame, 1, nil})
	if err != nil {
		t.Fatal(err)
	}
	if f, err := rx.open(second); err != nil || len(f.body) != 0 {
		t.Fatalf("empty datagram failed: %v", err)
	}
	if f, err := rx.open(first); err != nil || string(f.body) != "first" {
		t.Fatalf("valid reordered datagram failed: %v", err)
	}
	if _, err = rx.open(first); err == nil {
		t.Fatal("duplicate accepted")
	}
	tx.next = nativeUDPReplayWidth
	newPacket, err := tx.seal(frame{datagramFrame, 1, []byte("boundary")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rx.open(newPacket); err != nil {
		t.Fatal(err)
	}
	if _, err = rx.open(first); err == nil {
		t.Fatal("packet outside replay window accepted")
	}
	p.senderRole = 1
	if _, err = newNativeUDPPacketKey(root, p).open(newPacket); err == nil {
		t.Fatal("packet accepted with opposite direction key")
	}
}

func TestNativeUDPProbeUsesActualWireSize(t *testing.T) {
	root := [32]byte{9}
	p := nativeUDPParameters{reference: 1, receiveID: 44, wireLimit: 1400}
	tx, rx := newNativeUDPPacketKey(root, p), newNativeUDPPacketKey(root, p)
	token := [16]byte{1, 2, 3}
	for _, size := range []int{56, 1232, 1240, 1400} {
		probe, err := nativeUDPProbe(token, size)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := tx.seal(probe)
		if err != nil || len(wire) != size {
			t.Fatalf("size %d, actual %d, error %v", size, len(wire), err)
		}
		received, err := rx.open(wire)
		if err != nil || received.kind != nativeUDPChallenge || !bytes.Equal(received.body[:16], token[:]) {
			t.Fatalf("invalid probe: %v", err)
		}
		if _, err := rx.open(wire[:len(wire)-1]); err == nil {
			t.Fatal("truncated probe accepted")
		}
	}
}
