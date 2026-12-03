// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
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
}

func newNativeUDPPacketKey(root [32]byte, p nativeUDPParameters) *nativeUDPPacketKey {
	material := append(make([]byte, 0, 77), root[:]...)
	material = binary.BigEndian.AppendUint32(material, p.reference)
	material = append(material, p.clientSalt[:]...)
	material = append(material, p.serverSalt[:]...)
	material = binary.BigEndian.AppendUint64(material, p.receiveID)
	material = append(material, p.senderRole)
	return &nativeUDPPacketKey{aead: aesGCM(derive("OProto v1 udp channel key", material)), id: p.receiveID, wireLimit: p.wireLimit, started: time.Now()}
}

func (k *nativeUDPPacketKey) seal(f frame) ([]byte, error) {
	size := 8 + len(f.body)
	if size+32 > k.wireLimit {
		return nil, errUDPDrop
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.next == math.MaxUint64 || k.records >= recordCountLimit || uint64(size) > recordByteLimit-k.bytes ||
		time.Since(k.started) >= recordTimeLimit {
		return nil, errors.New("OProto native UDP send key exhausted")
	}
	b := make([]byte, nativeUDPHeaderSize, nativeUDPHeaderSize+size+k.aead.Overhead())
	binary.BigEndian.PutUint64(b, k.id)
	binary.BigEndian.PutUint64(b[8:], k.next)
	var nonce [12]byte
	copy(nonce[4:], b[8:])
	packet := appendFrame(b, f)
	b = k.aead.Seal(b, nonce[:], packet[nativeUDPHeaderSize:], b)
	k.next++
	k.records++
	k.bytes += uint64(size)
	return b, nil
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
	plain, err := k.aead.Open(nil, nonce[:], packet[16:], packet[:16])
	if err != nil {
		return frame{}, errUDPDrop
	}
	// Authenticated malformed frames also consume their packet number.
	k.mark(n)
	k.records++
	k.bytes += uint64(len(plain))
	if len(plain) < 8 || plain[1] != 0 || int(binary.BigEndian.Uint16(plain[6:])) != len(plain)-8 {
		return frame{}, errUDPDrop
	}
	f := frame{plain[0], binary.BigEndian.Uint32(plain[2:]), plain[8:]}
	switch f.kind {
	case datagramFrame:
		if f.id == 0 {
			return frame{}, errUDPDrop
		}
	case nativeUDPChallenge:
		if f.id != 0 || len(f.body) < 16 {
			return frame{}, errUDPDrop
		}
		for _, b := range f.body[16:] {
			if b != 0 {
				return frame{}, errUDPDrop
			}
		}
	case nativeUDPResponse:
		if f.id != 0 || len(f.body) != 16 {
			return frame{}, errUDPDrop
		}
	case 0x14:
		if f.id != 0 {
			return frame{}, errUDPDrop
		}
	default:
		return frame{}, errUDPDrop
	}
	return f, nil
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
