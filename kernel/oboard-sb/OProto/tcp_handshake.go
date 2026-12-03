// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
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
)

type tcpKeys struct {
	sender, receiver *recordDirection
	udp              [32]byte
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
	keys := tcpKeys{client, receiver, derive("OProto v1 udp root", serverMaterial)}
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
	material := helloMaterial(p, prefix[8:])
	aead := aesGCM(derive("OProto v1 client hello key", material))
	var nonce [12]byte
	ch := aead.Seal(prefix[:], nonce[:], plain[:], prefix[:])
	if err := writeAll(conn, ch); err != nil {
		return tcpKeys{}, err
	}
	var sh [serverHelloSize]byte
	if _, err := io.ReadFull(conn, sh[:]); err != nil {
		return tcpKeys{}, err
	}
	keyInput, aad := serverHelloCipher(material, ch, sh[:16])
	aead = aesGCM(derive("OProto v1 server hello key", keyInput))
	msg, err := aead.Open(nil, nonce[:], sh[16:], aad)
	if err != nil || msg[0] != 1 || msg[1] != helloChallenge || binary.BigEndian.Uint16(msg[2:]) != 0 ||
		!currentHelloTime(msg[4:12]) || subtle.ConstantTimeCompare(msg[12:28], link[:]) != 1 || binary.BigEndian.Uint32(msg[28:]) != 0 {
		return tcpKeys{}, errProtocol
	}
	keys := makeTrafficKeys(material, ch, sh[:16], link, false)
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
	if err != nil || msg[0] != 1 || msg[1] != 1 || binary.BigEndian.Uint16(msg[2:]) != 0 ||
		!currentHelloTime(msg[4:12]) || binary.BigEndian.Uint32(msg[28:]) != 0 {
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	link := [16]byte(msg[12:28])
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	plain := helloPlain(helloChallenge, link)
	keyInput, aad := serverHelloCipher(material, ch[:], salt[:])
	aead = aesGCM(derive("OProto v1 server hello key", keyInput))
	sh := aead.Seal(salt[:], nonce[:], plain[:], aad)
	if err := writeAll(conn, sh); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	keys := makeTrafficKeys(material, ch[:], salt[:], link, true)
	finish, err := keys.receiver.unseal(conn)
	h := blake3.Sum256(append(ch[:], sh...))
	if err != nil || len(finish) != 40 || finish[0] != finishFrame || finish[1] != 0 || binary.BigEndian.Uint32(finish[2:]) != 0 ||
		binary.BigEndian.Uint16(finish[6:]) != 32 || subtle.ConstantTimeCompare(finish[8:], h[:]) != 1 {
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	return keys, p, nil
}
