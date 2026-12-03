// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/zeebo/blake3"
)

const (
	clientHelloSize = 72
	serverHelloSize = 64
	finishFrame     = 0x13
	helloChallenge  = 1
	helloAccept     = 0
	helloReject     = 2
	earlyRequest    = 1
)

type tcpKeys struct {
	sender, receiver *recordDirection
	udp              [32]byte
	early            []byte
	earlySent        bool
	earlyBytes       uint64
}

func helloMaterial(p PSKCredential, salt []byte) []byte {
	m := make([]byte, 0, 72)
	m = append(m, p.Key[:]...)
	m = append(m, p.ClientID[:]...)
	m = append(m, p.ServerID[:]...)
	m = append(m, p.Handle[:]...)
	return append(m, salt...)
}

func currentHelloTime(b []byte) bool {
	stamp := binary.BigEndian.Uint64(b)
	now := time.Now().Unix()
	return now >= 30 && stamp >= uint64(now-30) && stamp <= uint64(now+30)
}

func helloPlain(kind byte, id [16]byte) (b [32]byte) {
	b[0], b[1] = 1, kind
	binary.BigEndian.PutUint64(b[4:], uint64(time.Now().Unix()))
	copy(b[12:], id[:])
	return
}

func makeTrafficKeys(material, clientHello, serverSalt []byte, link [16]byte, server bool) tcpKeys {
	clientMaterial := append(append([]byte(nil), material...), link[:]...)
	h := blake3.Sum256(clientHello)
	serverMaterial := append(append(append([]byte(nil), clientMaterial...), serverSalt...), h[:]...)
	client := newRecordDirection(derive("OProto v1 client traffic secret", clientMaterial))
	receiver := newRecordDirection(derive("OProto v1 server traffic secret", serverMaterial))
	keys := tcpKeys{sender: client, receiver: receiver, udp: derive("OProto v1 udp root", serverMaterial)}
	if server {
		keys.sender, keys.receiver = keys.receiver, keys.sender
	}
	return keys
}

func serverHelloCipher(material, clientHello, serverSalt []byte) (cipherInput, aad []byte) {
	h := blake3.Sum256(clientHello)
	cipherInput = append(append(append([]byte(nil), material...), serverSalt...), h[:]...)
	aad = append(append([]byte(nil), clientHello...), serverSalt...)
	return
}

func clientTCPHandshake(conn net.Conn, p PSKCredential) (tcpKeys, error) {
	return negotiateTCPClient(conn, p, nil, [16]byte{})
}

func makeEarlyOpen(req Request, initial []byte, nativeUDP ...bool) ([]byte, error) {
	if len(initial) > 4096 {
		return nil, errProtocol
	}
	body, err := nativeOpen(req, false, false)
	if err != nil {
		return nil, err
	}
	var frames bytes.Buffer
	if err = writeFrame(&frames, tcpSettings(0, len(nativeUDP) != 0 && nativeUDP[0])); err != nil {
		return nil, err
	}
	if err = writeFrame(&frames, frame{open, 1, append(body, initial...)}); err != nil {
		return nil, err
	}
	return frames.Bytes(), nil
}

func negotiateTCPClient(conn net.Conn, p PSKCredential, early []byte, epoch [16]byte) (tcpKeys, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return tcpKeys{}, err
	}
	defer conn.SetDeadline(time.Time{})
	var prefix [24]byte
	copy(prefix[:], p.Handle[:])
	if _, err := rand.Read(prefix[8:]); err != nil {
		return tcpKeys{}, err
	}
	var link [16]byte
	if _, err := rand.Read(link[:]); err != nil {
		return tcpKeys{}, err
	}
	plain := helloPlain(1, link)
	if len(early) > 0 {
		if epoch == [16]byte{} || !validEarlyOpen(early) {
			return tcpKeys{}, errProtocol
		}
		plain[3] = earlyRequest
	}
	material := helloMaterial(p, prefix[8:])
	aead := aesGCM(derive("OProto v1 client hello key", material))
	var nonce [12]byte
	ch := aead.Seal(prefix[:], nonce[:], plain[:], prefix[:])
	var earlySender *recordDirection
	if len(early) > 0 {
		earlySender = makeTrafficKeys(material, ch, nil, link, false).sender
		var flight bytes.Buffer
		flight.Write(ch)
		if err := earlySender.seal(&flight, append(epoch[:], early...)); err != nil {
			return tcpKeys{}, err
		}
		if err := writeAll(conn, flight.Bytes()); err != nil {
			return tcpKeys{}, err
		}
	} else if err := writeAll(conn, ch); err != nil {
		return tcpKeys{}, err
	}
	var sh [serverHelloSize]byte
	if _, err := io.ReadFull(conn, sh[:]); err != nil {
		return tcpKeys{}, err
	}
	keyInput, aad := serverHelloCipher(material, ch, sh[:16])
	aead = aesGCM(derive("OProto v1 server hello key", keyInput))
	msg, err := aead.Open(nil, nonce[:], sh[16:], aad)
	if err != nil || msg[0] != 1 || msg[1] > helloReject || binary.BigEndian.Uint16(msg[2:]) != 0 ||
		!currentHelloTime(msg[4:12]) || subtle.ConstantTimeCompare(msg[12:28], link[:]) != 1 || binary.BigEndian.Uint32(msg[28:]) != 0 {
		return tcpKeys{}, errProtocol
	}
	keys := makeTrafficKeys(material, ch, sh[:16], link, false)
	if msg[1] == helloReject {
		return tcpKeys{}, errColdReplayDisabled
	}
	if earlySender != nil {
		if msg[1] != helloAccept {
			return tcpKeys{}, errProtocol
		}
		keys.sender = earlySender
		keys.earlySent = true
		r := bytes.NewReader(early)
		_, _, _, _, _ = readTCPSettings(r)
		f, _ := readFrame(r)
		_, initial, _ := parseNativeOpen(f.body)
		keys.earlyBytes = uint64(len(initial))
		return keys, nil
	} else if msg[1] != helloChallenge {
		return tcpKeys{}, errProtocol
	}
	h := blake3.Sum256(append(ch, sh[:]...))
	var finish [40]byte
	finish[0] = finishFrame
	binary.BigEndian.PutUint16(finish[6:], 32)
	copy(finish[8:], h[:])
	if err := keys.sender.seal(conn, finish[:]); err != nil {
		return tcpKeys{}, err
	}
	return keys, nil
}

func serverTCPHandshake(conn net.Conn, lookup func([8]byte) (PSKCredential, bool)) (tcpKeys, PSKCredential, error) {
	return negotiateTCPServer(conn, lookup, nil)
}

type coldAcceptFunc func(PSKCredential, coldReplayID, int64, [16]byte, Request) error

func negotiateTCPServer(conn net.Conn, lookup func([8]byte) (PSKCredential, bool), replay coldAcceptFunc) (tcpKeys, PSKCredential, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	defer conn.SetDeadline(time.Time{})
	var ch [clientHelloSize]byte
	if _, err := io.ReadFull(conn, ch[:]); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	p, ok := lookup([8]byte(ch[:8]))
	if !ok || subtle.ConstantTimeCompare(ch[:8], p.Handle[:]) != 1 {
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	material := helloMaterial(p, ch[8:24])
	aead := aesGCM(derive("OProto v1 client hello key", material))
	var nonce [12]byte
	msg, err := aead.Open(nil, nonce[:], ch[24:], ch[:24])
	if err != nil || msg[0] != 1 || msg[1] != 1 || binary.BigEndian.Uint16(msg[2:]) > earlyRequest ||
		!currentHelloTime(msg[4:12]) || binary.BigEndian.Uint32(msg[28:]) != 0 {
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	link := [16]byte(msg[12:28])
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	keys := makeTrafficKeys(material, ch[:], salt[:], link, true)
	status := byte(helloChallenge)
	if msg[3] != 0 {
		// Before a trusted receive generation is available, never process early data.
		status = helloReject
		if replay != nil {
			early, err := keys.receiver.unseal(conn)
			if err != nil || len(early) < 16 {
				return tcpKeys{}, PSKCredential{}, errProtocol
			}
			epoch := [16]byte(early[:16])
			early = early[16:]
			request, valid := parseEarlyOpen(early)
			if !valid {
				return tcpKeys{}, PSKCredential{}, errProtocol
			}
			id := coldReplayID{p.Handle, [16]byte(ch[8:24])}
			if replay(p, id, int64(binary.BigEndian.Uint64(msg[4:12])), epoch, request) == nil {
				keys.early = early
				status = helloAccept
			}
		}
	}
	plain := helloPlain(status, link)
	keyInput, aad := serverHelloCipher(material, ch[:], salt[:])
	aead = aesGCM(derive("OProto v1 server hello key", keyInput))
	sh := aead.Seal(salt[:], nonce[:], plain[:], aad)
	if err := writeAll(conn, sh); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	if status == helloAccept {
		return keys, p, nil
	}
	if status == helloReject {
		return tcpKeys{}, PSKCredential{}, errColdReplayDisabled
	}
	finish, err := keys.receiver.unseal(conn)
	h := blake3.Sum256(append(ch[:], sh...))
	if err != nil || len(finish) != 40 || finish[0] != finishFrame || finish[1] != 0 || binary.BigEndian.Uint32(finish[2:]) != 0 ||
		binary.BigEndian.Uint16(finish[6:]) != 32 || subtle.ConstantTimeCompare(finish[8:], h[:]) != 1 {
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	return keys, p, nil
}

func validEarlyOpen(raw []byte) bool {
	_, ok := parseEarlyOpen(raw)
	return ok
}

func parseEarlyOpen(raw []byte) (Request, bool) {
	if len(raw) == 0 || len(raw) > recordMax {
		return Request{}, false
	}
	r := bytes.NewReader(raw)
	if _, _, _, _, err := readTCPSettings(r); err != nil {
		return Request{}, false
	}
	f, err := readFrame(r)
	if err != nil || r.Len() != 0 || f.kind != open || f.id != 1 || len(f.body) < 20 || f.body[16] != 1 || f.body[17] != 0 {
		return Request{}, false
	}
	request, initial, err := parseNativeOpen(f.body)
	return request, err == nil && len(initial) <= 4096 && request.Route != 0 && request.Grant != 0
}
