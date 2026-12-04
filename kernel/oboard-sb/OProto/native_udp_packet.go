// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"time"
)

const (
	nativeUDPHeaderSize  = 16
	nativeUDPOverhead    = 40
	nativeUDPReplayWidth = 4096
	nativeUDPChallenge   = 0x0d
	nativeUDPResponse    = 0x0e
)

var errUDPDrop = errors.New("discarded OProto native UDP packet")

type nativeUDPParameters struct {
	reference              uint32
	receiveID              uint64
	clientSalt, serverSalt [16]byte
	senderRole             byte
	wireLimit              int
}

type nativeUDPPacketKey struct {
	mu        sync.Mutex
	aead      cipher.AEAD
	id        uint64
	wireLimit int
	next      uint64
	records   uint64
	bytes     uint64
	started   time.Time
	highest   uint64
	seen      bool
	replay    [nativeUDPReplayWidth / 64]uint64
	txBuf     []byte
	rxScratch []byte
}

func newNativeUDPPacketKey(root [32]byte, p nativeUDPParameters) *nativeUDPPacketKey {
	material := append(make([]byte, 0, 77), root[:]...)
	material = binary.BigEndian.AppendUint32(material, p.reference)
	material = append(material, p.clientSalt[:]...)
	material = append(material, p.serverSalt[:]...)
	material = binary.BigEndian.AppendUint64(material, p.receiveID)
	material = append(material, p.senderRole)
	return &nativeUDPPacketKey{
		aead:      aesGCM(derive("OProto v1 udp channel key", material)),
		id:        p.receiveID,
		wireLimit: p.wireLimit,
		started:   time.Now(),
		txBuf:     make([]byte, 0, udpMaximum+16),
		rxScratch: make([]byte, 0, udpMaximum),
	}
}

func (k *nativeUDPPacketKey) seal(f frame) ([]byte, error) {
	wire, err := k.sealShaped(f, 0, nil)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(wire), nil
}

// sealAndWrite seals a UDP frame (plus optional PADDING frame of padBytes >= 8) into k.txBuf
// without heap allocation and writes it directly through writeFn while guarding k.txBuf.
func (k *nativeUDPPacketKey) sealAndWrite(f frame, padBytes int, writeFn func([]byte) (int, error)) (int, error) {
	if padBytes > 0 && padBytes < 8 {
		padBytes = 0
	}
	size := 8 + len(f.body) + padBytes
	if size+32 > k.wireLimit {
		return 0, errUDPDrop
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	wire, err := k.sealLocked(f, padBytes, size)
	if err != nil {
		return 0, err
	}
	n, err := writeFn(wire)
	if err == nil && n != len(wire) {
		return len(wire), errUDPDrop
	}
	return len(wire), err
}

func (k *nativeUDPPacketKey) sealShaped(f frame, padBytes int, dst []byte) ([]byte, error) {
	if padBytes > 0 && padBytes < 8 {
		padBytes = 0
	}
	size := 8 + len(f.body) + padBytes
	if size+32 > k.wireLimit {
		return nil, errUDPDrop
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	wire, err := k.sealLocked(f, padBytes, size)
	if err != nil {
		return nil, err
	}
	return append(dst[:0], wire...), nil
}

func (k *nativeUDPPacketKey) sealLocked(f frame, padBytes, size int) ([]byte, error) {
	if k.next == math.MaxUint64 || k.records >= recordCountLimit || uint64(size) > recordByteLimit-k.bytes ||
		time.Since(k.started) >= recordTimeLimit {
		return nil, errors.New("OProto native UDP send key exhausted")
	}
	total := nativeUDPHeaderSize + size + k.aead.Overhead()
	if cap(k.txBuf) < total {
		k.txBuf = make([]byte, total)
	}
	b := k.txBuf[:nativeUDPHeaderSize]
	binary.BigEndian.PutUint64(b, k.id)
	binary.BigEndian.PutUint64(b[8:], k.next)
	var nonce [12]byte
	copy(nonce[4:], b[8:])
	plain := appendFrame(b, f)
	if padBytes >= 8 {
		plain = appendPaddingFrame(plain, padBytes)
	}
	out := k.aead.Seal(b, nonce[:], plain[nativeUDPHeaderSize:], b)
	k.txBuf = out
	k.next++
	k.records++
	k.bytes += uint64(size)
	return out, nil
}

func (k *nativeUDPPacketKey) open(packet []byte) (frame, error) {
	if len(packet) < nativeUDPOverhead || len(packet) > k.wireLimit || binary.BigEndian.Uint64(packet) != k.id {
		return frame{}, errUDPDrop
	}
	n := binary.BigEndian.Uint64(packet[8:])
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.replayed(n) || k.records >= recordCountLimit || uint64(len(packet)-32) > recordByteLimit-k.bytes {
		return frame{}, errUDPDrop
	}
	var nonce [12]byte
	copy(nonce[4:], packet[8:16])
	plainLen := len(packet) - 32
	if cap(k.rxScratch) < plainLen {
		k.rxScratch = make([]byte, plainLen)
	}
	plain, err := k.aead.Open(k.rxScratch[:0], nonce[:], packet[16:], packet[:16])
	if err != nil {
		return frame{}, errUDPDrop
	}
	// Authenticated malformed frames also consume their packet number.
	k.mark(n)
	k.records++
	k.bytes += uint64(len(plain))
	if len(plain) < 8 || plain[1] != 0 {
		return frame{}, errUDPDrop
	}
	bodyLen := int(binary.BigEndian.Uint16(plain[6:]))
	end := 8 + bodyLen
	if end > len(plain) {
		return frame{}, errUDPDrop
	}
	if end < len(plain) {
		// Allow exactly one trailing PADDING frame (0x14, id=0) for UDP traffic shaping.
		tail := plain[end:]
		if len(tail) < 8 || tail[0] != paddingFrame || tail[1] != 0 || binary.BigEndian.Uint32(tail[2:]) != 0 ||
			8+int(binary.BigEndian.Uint16(tail[6:])) != len(tail) {
			return frame{}, errUDPDrop
		}
	}
	kind := plain[0]
	id := binary.BigEndian.Uint32(plain[2:])
	body := plain[8:end]
	switch kind {
	case datagramFrame:
		if id == 0 {
			return frame{}, errUDPDrop
		}
		// Copy payload slice out of k.rxScratch so the queued datagram owns its bytes.
		body = bytes.Clone(body)
	case nativeUDPChallenge:
		if id != 0 || len(body) < 16 || end != len(plain) {
			return frame{}, errUDPDrop
		}
		for _, b := range body[16:] {
			if b != 0 {
				return frame{}, errUDPDrop
			}
		}
		body = bytes.Clone(body[:16])
	case nativeUDPResponse:
		if id != 0 || len(body) != 16 || end != len(plain) {
			return frame{}, errUDPDrop
		}
		body = bytes.Clone(body)
	case paddingFrame:
		if id != 0 || end != len(plain) {
			return frame{}, errUDPDrop
		}
		body = nil
	default:
		return frame{}, errUDPDrop
	}
	return frame{kind, id, body}, nil
}

func (k *nativeUDPPacketKey) replayed(n uint64) bool {
	if !k.seen || n > k.highest {
		return false
	}
	if k.highest-n >= nativeUDPReplayWidth {
		return true
	}
	word := (n / nativeUDPReplayWidthWord) % uint64(len(k.replay))
	return k.replay[word]&(uint64(1)<<(n%nativeUDPReplayWidthWord)) != 0
}

const nativeUDPReplayWidthWord = 64

func (k *nativeUDPPacketKey) mark(n uint64) {
	if !k.seen || n > k.highest {
		if !k.seen || n-k.highest >= nativeUDPReplayWidth {
			clear(k.replay[:])
		} else {
			// Clear exactly the traversed ring slots, including partial words.
			for v := k.highest; v < n; {
				v++
				word := (v / nativeUDPReplayWidthWord) % uint64(len(k.replay))
				k.replay[word] &^= uint64(1) << (v % nativeUDPReplayWidthWord)
			}
		}
		k.highest, k.seen = n, true
	}
	word := (n / nativeUDPReplayWidthWord) % uint64(len(k.replay))
	k.replay[word] |= uint64(1) << (n % nativeUDPReplayWidthWord)
}

func nativeUDPProbe(token [16]byte, wireSize int) (frame, error) {
	if wireSize < 56 || wireSize > 65507 {
		return frame{}, errUDPDrop
	}
	body := make([]byte, wireSize-nativeUDPOverhead)
	copy(body, token[:])
	return frame{kind: nativeUDPChallenge, body: body}, nil
}
