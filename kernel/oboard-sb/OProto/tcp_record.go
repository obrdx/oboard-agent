// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"time"

	"github.com/zeebo/blake3"
)

const (
	recordMax        = 16384
	recordCountLimit = 1048576
	recordByteLimit  = 1 << 30
	recordTimeLimit  = 30 * time.Minute
	rekeyFrame       = 0x0f
)

type recordDirection struct {
	root            [32]byte
	epoch           uint32
	next            uint64
	recordCount     uint64
	byteCount       uint64
	started         time.Time
	length, payload cipher.AEAD
	sealed          []byte
}

func derive(context string, material []byte) (secret [32]byte) {
	blake3.DeriveKey(context, material, secret[:])
	return
}

func aesGCM(secret [32]byte) cipher.AEAD {
	block, _ := aes.NewCipher(secret[:16])
	aead, _ := cipher.NewGCM(block)
	return aead
}

func newRecordDirection(root [32]byte) *recordDirection {
	d := &recordDirection{root: root}
	d.install(0, [16]byte{})
	return d
}

func (d *recordDirection) install(epoch uint32, salt [16]byte) {
	keyInput := binary.BigEndian.AppendUint32(append(make([]byte, 0, 52), d.root[:]...), epoch)
	keyInput = append(keyInput, salt[:]...)
	d.length = aesGCM(derive("OProto v1 length key", keyInput))
	d.payload = aesGCM(derive("OProto v1 payload key", keyInput))
	d.epoch = epoch
	d.recordCount, d.byteCount = 0, 0
	d.started = time.Now()
}

func (d *recordDirection) nonce() (n [12]byte) {
	binary.BigEndian.PutUint64(n[4:], d.next)
	return
}

func (d *recordDirection) canRecord(size int) bool {
	return size > 0 && size <= recordMax && d.next < math.MaxUint64 && d.recordCount < recordCountLimit && d.byteCount+uint64(size) <= recordByteLimit
}

func (d *recordDirection) advance(size int) {
	d.next++
	d.recordCount++
	d.byteCount += uint64(size)
}

func (d *recordDirection) seal(w io.Writer, p []byte) error {
	if !d.canRecord(len(p)) {
		return errors.New("OProto record limit exceeded")
	}
	nonce := d.nonce()
	var aad [22]byte
	binary.BigEndian.PutUint32(aad[:], d.epoch)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(p)))
	b := d.length.Seal(d.sealed[:0], nonce[:], length[:], aad[:4])
	copy(aad[4:], b)
	b = d.payload.Seal(b, nonce[:], p, aad[:])
	d.sealed = b
	d.advance(len(p))
	return writeAll(w, b)
}

func (d *recordDirection) unseal(r io.Reader) ([]byte, error) {
	return d.unsealInto(r, nil)
}

func (d *recordDirection) unsealInto(r io.Reader, scratch []byte) ([]byte, error) {
	var aad [22]byte
	binary.BigEndian.PutUint32(aad[:], d.epoch)
	if _, err := io.ReadFull(r, aad[4:]); err != nil {
		return nil, err
	}
	nonce := d.nonce()
	length, err := d.length.Open(nil, nonce[:], aad[4:], aad[:4])
	if err != nil {
		return nil, errProtocol
	}
	n := int(binary.BigEndian.Uint16(length))
	if !d.canRecord(n) {
		return nil, errProtocol
	}
	size := n + d.payload.Overhead()
	if cap(scratch) < size {
		scratch = make([]byte, size)
	}
	buf := scratch[:size]
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	p, err := d.payload.Open(buf[:0], nonce[:], buf, aad[:])
	if err != nil {
		return nil, errProtocol
	}
	d.advance(len(p))
	return p, nil
}

func (d *recordDirection) sendRekey(w io.Writer) error {
	if d.epoch == math.MaxUint32 {
		return errors.New("OProto epoch exhausted")
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return err
	}
	var rekey [28]byte
	rekey[0] = rekeyFrame
	binary.BigEndian.PutUint16(rekey[6:], 20)
	binary.BigEndian.PutUint32(rekey[8:], d.epoch+1)
	copy(rekey[12:], salt[:])
	if err := d.seal(w, rekey[:]); err != nil {
		return err
	}
	d.install(d.epoch+1, salt)
	return nil
}

func (d *recordDirection) receiveRekey(f frame) error {
	if f.id != 0 || len(f.body) != 20 || d.epoch == math.MaxUint32 || binary.BigEndian.Uint32(f.body) != d.epoch+1 {
		return errProtocol
	}
	d.install(d.epoch+1, [16]byte(f.body[4:]))
	return nil
}

func writeAll(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}
