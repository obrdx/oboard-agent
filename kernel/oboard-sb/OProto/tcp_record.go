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

	"github.com/sagernet/sing/common/buf"
	"github.com/zeebo/blake3"
)

const (
	recordMax           = 65400
	recordFrontHeadroom = 26 // 18-byte sealed length + 8-byte OProto frame header
	recordRearHeadroom  = 16 // 16-byte payload AEAD tag
	recordOverhead      = 34 // 18-byte sealed length + 16-byte payload tag
	recordCountLimit    = 1048576
	recordByteLimit     = 1 << 30
	recordTimeLimit     = 30 * time.Minute
	rekeyFrame          = 0x0f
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

func (d *recordDirection) needsRekey(extraRecords uint64, extraBytes uint64) bool {
	if d.recordCount+extraRecords+1 > recordCountLimit || d.byteCount+extraBytes+28 > recordByteLimit {
		return true
	}
	if d.recordCount == 0 || (d.recordCount+extraRecords)>>10 != d.recordCount>>10 {
		return time.Since(d.started) >= recordTimeLimit
	}
	return false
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
	need := len(p) + recordOverhead
	if cap(d.sealed) < need {
		d.sealed = make([]byte, 0, max(need, 4096))
	}
	b := d.length.Seal(d.sealed[:0], nonce[:], length[:], aad[:4])
	copy(aad[4:], b)
	b = d.payload.Seal(b, nonce[:], p, aad[:])
	d.sealed = b
	d.advance(len(p))
	return writeAll(w, b)
}

// sealFrameInPlace encrypts a single frame (plus optional PADDING frame of padBytes >= 8)
// directly inside b when b has sufficient front/rear headroom, returning the wire slice
// inside b without writing to the socket so callers can batch multiple records into writev.
func (d *recordDirection) sealFrameInPlace(b *buf.Buffer, kind byte, id uint32, padBytes int) ([]byte, bool, error) {
	if padBytes < 8 {
		padBytes = 0
	}
	bodyLen := b.Len()
	plainLen := 8 + bodyLen + padBytes
	if !d.canRecord(plainLen) {
		return nil, false, errors.New("OProto record limit exceeded")
	}
	if b.Start() < recordFrontHeadroom || b.FreeLen() < recordRearHeadroom+padBytes {
		return nil, false, nil
	}
	if padBytes >= 8 {
		padBody := padBytes - 8
		pad := b.Extend(padBytes)
		pad[0], pad[1] = paddingFrame, 0
		binary.BigEndian.PutUint32(pad[2:6], 0)
		binary.BigEndian.PutUint16(pad[6:8], uint16(padBody))
		if padBody > 0 {
			clear(pad[8:])
		}
	}
	hdr := b.ExtendHeader(recordFrontHeadroom)
	hdr[18], hdr[19] = kind, 0
	binary.BigEndian.PutUint32(hdr[20:24], id)
	binary.BigEndian.PutUint16(hdr[24:26], uint16(bodyLen))
	nonce := d.nonce()
	var aad [22]byte
	binary.BigEndian.PutUint32(aad[:], d.epoch)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(plainLen))
	d.length.Seal(hdr[:0], nonce[:], length[:], aad[:4])
	copy(aad[4:], hdr[:18])
	d.payload.Seal(hdr[18:18], nonce[:], b.From(18), aad[:])
	b.Extend(recordRearHeadroom)
	d.advance(plainLen)
	return b.Bytes(), true, nil
}

// sealFrameBuffer encrypts a single frame (plus optional PADDING frame of padBytes >= 8)
// directly inside b when b has sufficient front/rear headroom, avoiding all payload copies.
func (d *recordDirection) sealFrameBuffer(w io.Writer, b *buf.Buffer, kind byte, id uint32, padBytes int) (int, error) {
	if wire, ok, err := d.sealFrameInPlace(b, kind, id, padBytes); err != nil {
		return 0, err
	} else if ok {
		return len(wire), writeAll(w, wire)
	}
	return d.sealSingleFrame(w, kind, id, b.Bytes(), padBytes)
}

// sealSingleFrame writes one frame (+ optional PADDING frame) into d.sealed and seals in place,
// avoiding an intermediate sendScratch copy on plain net.Conn Write calls.
func (d *recordDirection) sealSingleFrame(w io.Writer, kind byte, id uint32, body []byte, padBytes int) (int, error) {
	if padBytes < 8 {
		padBytes = 0
	}
	bodyLen := len(body)
	plainLen := 8 + bodyLen + padBytes
	if !d.canRecord(plainLen) {
		return 0, errors.New("OProto record limit exceeded")
	}
	total := plainLen + recordOverhead
	if cap(d.sealed) < total {
		d.sealed = make([]byte, total)
	}
	out := d.sealed[:total]
	out[18], out[19] = kind, 0
	binary.BigEndian.PutUint32(out[20:24], id)
	binary.BigEndian.PutUint16(out[24:26], uint16(bodyLen))
	copy(out[26:], body)
	if padBytes >= 8 {
		off := 26 + bodyLen
		padBody := padBytes - 8
		out[off], out[off+1] = paddingFrame, 0
		binary.BigEndian.PutUint32(out[off+2:off+6], 0)
		binary.BigEndian.PutUint16(out[off+6:off+8], uint16(padBody))
		if padBody > 0 {
			clear(out[off+8 : off+padBytes])
		}
	}
	nonce := d.nonce()
	var aad [22]byte
	binary.BigEndian.PutUint32(aad[:], d.epoch)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(plainLen))
	d.length.Seal(out[:0], nonce[:], length[:], aad[:4])
	copy(aad[4:], out[:18])
	d.payload.Seal(out[18:18], nonce[:], out[18:18+plainLen], aad[:])
	d.sealed = out
	d.advance(plainLen)
	return len(out), writeAll(w, out)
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
	var lenBuf [2]byte
	length, err := d.length.Open(lenBuf[:0], nonce[:], aad[4:], aad[:4])
	if err != nil {
		return nil, errProtocol
	}
	n := int(binary.BigEndian.Uint16(length))
	if !d.canRecord(n) {
		return nil, errProtocol
	}
	size := n + recordRearHeadroom
	if cap(scratch) < size {
		scratch = make([]byte, size)
	}
	bufSlice := scratch[:size]
	if _, err := io.ReadFull(r, bufSlice); err != nil {
		return nil, err
	}
	p, err := d.payload.Open(bufSlice[:0], nonce[:], bufSlice, aad[:])
	if err != nil {
		return nil, errProtocol
	}
	d.advance(len(p))
	return p, nil
}

// unsealBuffer decrypts a record directly into a pooled sing buf.Buffer with 18 bytes of
// leading headroom (becoming 26 bytes after advancing past an 8-byte frame header) and at least
// 16 bytes of trailing headroom for zero-copy forwarding to another OProto hop.
func (d *recordDirection) unsealBuffer(r io.Reader) (*buf.Buffer, error) {
	var aad [22]byte
	binary.BigEndian.PutUint32(aad[:], d.epoch)
	if _, err := io.ReadFull(r, aad[4:]); err != nil {
		return nil, err
	}
	nonce := d.nonce()
	var lenBuf [2]byte
	length, err := d.length.Open(lenBuf[:0], nonce[:], aad[4:], aad[:4])
	if err != nil {
		return nil, errProtocol
	}
	n := int(binary.BigEndian.Uint16(length))
	if !d.canRecord(n) {
		return nil, errProtocol
	}
	b := buf.NewSize(18 + n + recordRearHeadroom)
	b.Resize(18, 0)
	raw := b.Extend(n + recordRearHeadroom)
	if _, err := io.ReadFull(r, raw); err != nil {
		b.Release()
		return nil, err
	}
	if _, err := d.payload.Open(raw[:0], nonce[:], raw, aad[:]); err != nil {
		b.Release()
		return nil, errProtocol
	}
	b.Truncate(n)
	d.advance(n)
	return b, nil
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
