// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/zeebo/blake3"
)

const (
	// ClientHello: 16B client_salt + 8B stealth peer_tag + 64B encrypted payload (32B header + 32B X25519 pub) + 16B GCM tag.
	clientHelloSize = 104
	// ServerHello: 16B server_salt + 64B encrypted payload (32B header + 32B X25519 pub) + 16B GCM tag.
	serverHelloSize = 96
	helloPlainSize  = 64
	finishFrame     = 0x13
	helloChallenge  = 1
	helloAccept     = 0
	helloReject     = 2
	earlyRequest    = 1
)

// antiProbeMaxDelay bounds the silent drain window applied when an unrecognized or invalid
// ClientHello arrives on a TCP listener. Tests may zero this to avoid waiting during negative cases.
var antiProbeMaxDelay = 3500 * time.Millisecond

// preAuthReadTimeout caps how long an unauthenticated TCP connection may stall before sending ClientHello.
var preAuthReadTimeout = 5 * time.Second

// activeProbeSlots caps concurrent silent anti-probe drains so probe floods cannot pin server goroutines/FDs.
var activeProbeSlots = make(chan struct{}, 32)

// PeerMatcher matches a ClientHello's (clientSalt, peerTag) against provisioned peer credentials
// without exposing plaintext handles on the wire.
type PeerMatcher func(salt, tag []byte) (PSKCredential, bool)

type tcpServerSettings struct {
	capacity   int
	flowCredit uint64
	linkCredit uint64
	nativeUDP  bool
}

type pendingEarlyHandshake struct {
	material []byte
	ch       []byte
	link     [16]byte
	epoch    [16]byte
	priv     *ecdh.PrivateKey
	onReject func([16]byte)
}

type tcpKeys struct {
	sender, receiver *recordDirection
	udp              [32]byte
	early            []byte
	earlySent        bool
	earlyPacket      bool
	earlyNative      bool
	earlyFallback    bool
	earlyPacketAddr  bool
	earlyTarget      string
	earlyBytes       uint64
	serverSettings   *tcpServerSettings
	pendingEarly     *pendingEarlyHandshake
	reader           *bufio.Reader
}

func peerTag(p PSKCredential, salt []byte) [8]byte {
	var m [40]byte
	copy(m[0:16], p.Key[:])
	copy(m[16:24], p.Handle[:])
	copy(m[24:40], salt[:16])
	d := derive("OProto v1 peer tag", m[:])
	return [8]byte(d[:8])
}

func matchPeerCredential(p PSKCredential, salt, tag []byte) bool {
	if len(salt) != 16 || len(tag) != 8 {
		return false
	}
	expected := peerTag(p, salt)
	return subtle.ConstantTimeCompare(expected[:], tag) == 1
}

func matchSinglePeer(p PSKCredential) PeerMatcher {
	return func(salt, tag []byte) (PSKCredential, bool) {
		if matchPeerCredential(p, salt, tag) {
			return p, true
		}
		return PSKCredential{}, false
	}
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
	now := currentTime().Unix()
	return now >= 30 && stamp >= uint64(now-30) && stamp <= uint64(now+30)
}

func helloPlain(kind byte, id [16]byte, pub []byte) (b [helloPlainSize]byte) {
	b[0], b[1] = 1, kind
	binary.BigEndian.PutUint64(b[4:], uint64(currentTime().Unix()))
	copy(b[12:28], id[:])
	copy(b[32:64], pub)
	return
}

// makeTrafficKeys derives directional traffic and Native UDP keys.
// When dhSecret is 32 bytes (ephemeral X25519 ECDH shared secret), both traffic directions
// and the Native UDP root enjoy full Perfect Forward Secrecy (PFS).
// When dhSecret is nil (0-RTT Flight 1 EarlyRecord before ServerHello arrives), only the
// single-record early sender/receiver key is derived.
func makeTrafficKeys(material, clientHello, serverSalt, dhSecret []byte, link [16]byte, server bool) tcpKeys {
	clientMaterial := make([]byte, 0, len(material)+len(link)+len(dhSecret)+len(serverSalt)+32)
	clientMaterial = append(clientMaterial, material...)
	clientMaterial = append(clientMaterial, link[:]...)
	h := blake3.Sum256(clientHello)
	if len(dhSecret) > 0 {
		clientMaterial = append(clientMaterial, dhSecret...)
		clientMaterial = append(clientMaterial, serverSalt...)
		clientMaterial = append(clientMaterial, h[:]...)
	}
	serverMaterial := make([]byte, 0, len(material)+len(link)+len(dhSecret)+len(serverSalt)+32)
	serverMaterial = append(serverMaterial, material...)
	serverMaterial = append(serverMaterial, link[:]...)
	serverMaterial = append(serverMaterial, dhSecret...)
	serverMaterial = append(serverMaterial, serverSalt...)
	serverMaterial = append(serverMaterial, h[:]...)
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
	body, err := nativeOpen(req, false, false, false)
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

// makeEarlyPacketOpen builds a 0-RTT Flight 1 early frame carrying Client SETTINGS + a UDP/UoT OPEN
// (supporting Full Cone PacketAddr and seamless Native UDP + UoT fallback).
func makeEarlyPacketOpen(req Request, native, allowFallback, offerNativeUDP bool) ([]byte, error) {
	body, err := nativeOpen(req, true, native, allowFallback)
	if err != nil {
		return nil, err
	}
	var frames bytes.Buffer
	if err = writeFrame(&frames, tcpSettings(0, offerNativeUDP)); err != nil {
		return nil, err
	}
	if err = writeFrame(&frames, frame{open, 1, body}); err != nil {
		return nil, err
	}
	return frames.Bytes(), nil
}

// negotiateTCPClient performs a raw synchronous handshake (without pipelined server SETTINGS),
// retained for cryptographic handshake tests.
func negotiateTCPClient(conn net.Conn, p PSKCredential, early []byte, epoch [16]byte) (tcpKeys, error) {
	return negotiateTCPClientEx(conn, nil, p, early, epoch, false, nil)
}

func extractEarlyMeta(early []byte) (isPacket, isNative, allowFallback, packetAddr bool, target string, initialBytes uint64) {
	r := bytes.NewReader(early)
	_, _, _, _, _ = readTCPSettings(r)
	f, err := readFrame(r)
	if err != nil || len(f.body) < 20 {
		return
	}
	req, initial, err := parseNativeOpen(f.body)
	if err != nil {
		return
	}
	isPacket = f.body[16] == 2
	isNative = isPacket && (f.body[17] == 1 || f.body[17] == 3)
	allowFallback = isPacket && f.body[17] == 3
	packetAddr = req.PacketAddr
	target = req.Target
	initialBytes = uint64(len(initial))
	return
}

// startEarlyTCPClient writes ClientHello (with ephemeral X25519 pubkey & stealth peer tag) +
// EarlyRecord in Flight 1 and returns immediately without blocking for ServerHello.
// ServerHello + Server SETTINGS are verified asynchronously by readLoop via completeEarlyClient,
// which upgrades both traffic directions and Native UDP to full X25519 PFS keys before flow data flows.
func startEarlyTCPClient(conn net.Conn, br *bufio.Reader, p PSKCredential, early []byte, epoch [16]byte, onReject func([16]byte)) (tcpKeys, error) {
	if len(early) == 0 || epoch == [16]byte{} || !validEarlyOpen(early) {
		return tcpKeys{}, errProtocol
	}
	if br == nil {
		br = bufio.NewReaderSize(conn, tcpReadBufferSize)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return tcpKeys{}, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return tcpKeys{}, err
	}
	var prefix [24]byte
	if _, err := rand.Read(prefix[:16]); err != nil {
		return tcpKeys{}, err
	}
	tag := peerTag(p, prefix[:16])
	copy(prefix[16:24], tag[:])
	var link [16]byte
	if _, err := rand.Read(link[:]); err != nil {
		return tcpKeys{}, err
	}
	plain := helloPlain(1, link, priv.PublicKey().Bytes())
	plain[3] = earlyRequest
	material := helloMaterial(p, prefix[:16])
	aead := aesGCM(derive("OProto v1 client hello key", material))
	var nonce [12]byte
	ch := aead.Seal(prefix[:], nonce[:], plain[:], prefix[:])
	earlySender := makeTrafficKeys(material, ch, nil, nil, link, false).sender
	var flight bytes.Buffer
	flight.Grow(len(ch) + len(epoch) + len(early) + recordOverhead)
	flight.Write(ch)
	payload := make([]byte, len(epoch)+len(early))
	copy(payload, epoch[:])
	copy(payload[len(epoch):], early)
	if err := earlySender.seal(&flight, payload); err != nil {
		return tcpKeys{}, err
	}
	if err := writeAll(conn, flight.Bytes()); err != nil {
		return tcpKeys{}, err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	isPacket, isNative, allowFallback, packetAddr, target, initialBytes := extractEarlyMeta(early)
	return tcpKeys{
		sender:          earlySender,
		earlySent:       true,
		earlyPacket:     isPacket,
		earlyNative:     isNative,
		earlyFallback:   allowFallback,
		earlyPacketAddr: packetAddr,
		earlyTarget:     target,
		earlyBytes:      initialBytes,
		reader:          br,
		pendingEarly: &pendingEarlyHandshake{
			material: material,
			ch:       bytes.Clone(ch),
			link:     link,
			epoch:    epoch,
			priv:     priv,
			onReject: onReject,
		},
	}, nil
}

// completeEarlyClient reads ServerHello + Server SETTINGS for a non-blocking 0-RTT client link
// and derives the X25519 PFS directional sender/receiver and Native UDP keys.
func completeEarlyClient(conn net.Conn, br *bufio.Reader, p *pendingEarlyHandshake) (*recordDirection, *recordDirection, [32]byte, tcpServerSettings, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, nil, [32]byte{}, tcpServerSettings{}, err
	}
	defer conn.SetReadDeadline(time.Time{})
	var sh [serverHelloSize]byte
	if _, err := io.ReadFull(br, sh[:]); err != nil {
		return nil, nil, [32]byte{}, tcpServerSettings{}, err
	}
	var nonce [12]byte
	keyInput, aad := serverHelloCipher(p.material, p.ch, sh[:16])
	aead := aesGCM(derive("OProto v1 server hello key", keyInput))
	msg, err := aead.Open(nil, nonce[:], sh[16:], aad)
	if err != nil || len(msg) != helloPlainSize || msg[0] != 1 || msg[1] > helloReject || binary.BigEndian.Uint16(msg[2:]) != 0 ||
		!currentHelloTime(msg[4:12]) || subtle.ConstantTimeCompare(msg[12:28], p.link[:]) != 1 || binary.BigEndian.Uint32(msg[28:32]) != 0 {
		return nil, nil, [32]byte{}, tcpServerSettings{}, errProtocol
	}
	if msg[1] == helloReject {
		if p.onReject != nil {
			p.onReject(p.epoch)
		}
		return nil, nil, [32]byte{}, tcpServerSettings{}, errColdReplayDisabled
	}
	if msg[1] != helloAccept {
		return nil, nil, [32]byte{}, tcpServerSettings{}, errProtocol
	}
	serverPub, err := ecdh.X25519().NewPublicKey(msg[32:64])
	if err != nil {
		return nil, nil, [32]byte{}, tcpServerSettings{}, errProtocol
	}
	dhSecret, err := p.priv.ECDH(serverPub)
	if err != nil {
		return nil, nil, [32]byte{}, tcpServerSettings{}, errProtocol
	}
	keys := makeTrafficKeys(p.material, p.ch, sh[:16], dhSecret, p.link, false)
	rawSettings, err := keys.receiver.unseal(br)
	if err != nil {
		return nil, nil, [32]byte{}, tcpServerSettings{}, err
	}
	sr := bytes.NewReader(rawSettings)
	capVal, flow, linkCredit, native, err := readTCPSettings(sr)
	if err != nil || sr.Len() != 0 {
		return nil, nil, [32]byte{}, tcpServerSettings{}, errProtocol
	}
	return keys.sender, keys.receiver, keys.udp, tcpServerSettings{capVal, flow, linkCredit, native}, nil
}

// negotiateTCPClientEx runs the client handshake with stealth peer tag and ephemeral X25519 PFS.
// When expectServerSettings is true (all TCPLinks), ServerHello is immediately followed by Server
// SETTINGS in Flight 2, and Flight 3 coalesces FINISH + trailingClientFrames in one TCP write.
func negotiateTCPClientEx(conn net.Conn, br *bufio.Reader, p PSKCredential, early []byte, epoch [16]byte, expectServerSettings bool, trailingClientFrames []byte) (tcpKeys, error) {
	if br == nil {
		br = bufio.NewReaderSize(conn, tcpReadBufferSize)
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return tcpKeys{}, err
	}
	defer conn.SetDeadline(time.Time{})
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return tcpKeys{}, err
	}
	var prefix [24]byte
	if _, err := rand.Read(prefix[:16]); err != nil {
		return tcpKeys{}, err
	}
	tag := peerTag(p, prefix[:16])
	copy(prefix[16:24], tag[:])
	var link [16]byte
	if _, err := rand.Read(link[:]); err != nil {
		return tcpKeys{}, err
	}
	plain := helloPlain(1, link, priv.PublicKey().Bytes())
	if len(early) > 0 {
		if epoch == [16]byte{} || !validEarlyOpen(early) {
			return tcpKeys{}, errProtocol
		}
		plain[3] = earlyRequest
	}
	material := helloMaterial(p, prefix[:16])
	aead := aesGCM(derive("OProto v1 client hello key", material))
	var nonce [12]byte
	ch := aead.Seal(prefix[:], nonce[:], plain[:], prefix[:])
	var earlySender *recordDirection
	if len(early) > 0 {
		earlySender = makeTrafficKeys(material, ch, nil, nil, link, false).sender
		var flight bytes.Buffer
		flight.Write(ch)
		payload := make([]byte, len(epoch)+len(early))
		copy(payload, epoch[:])
		copy(payload[len(epoch):], early)
		if err := earlySender.seal(&flight, payload); err != nil {
			return tcpKeys{}, err
		}
		if err := writeAll(conn, flight.Bytes()); err != nil {
			return tcpKeys{}, err
		}
	} else if err := writeAll(conn, ch); err != nil {
		return tcpKeys{}, err
	}
	var sh [serverHelloSize]byte
	if _, err := io.ReadFull(br, sh[:]); err != nil {
		return tcpKeys{}, err
	}
	keyInput, aad := serverHelloCipher(material, ch, sh[:16])
	aead = aesGCM(derive("OProto v1 server hello key", keyInput))
	msg, err := aead.Open(nil, nonce[:], sh[16:], aad)
	if err != nil || len(msg) != helloPlainSize || msg[0] != 1 || msg[1] > helloReject || binary.BigEndian.Uint16(msg[2:]) != 0 ||
		!currentHelloTime(msg[4:12]) || subtle.ConstantTimeCompare(msg[12:28], link[:]) != 1 || binary.BigEndian.Uint32(msg[28:32]) != 0 {
		return tcpKeys{}, errProtocol
	}
	if msg[1] == helloReject {
		return tcpKeys{}, errColdReplayDisabled
	}
	serverPub, err := ecdh.X25519().NewPublicKey(msg[32:64])
	if err != nil {
		return tcpKeys{}, errProtocol
	}
	dhSecret, err := priv.ECDH(serverPub)
	if err != nil {
		return tcpKeys{}, errProtocol
	}
	keys := makeTrafficKeys(material, ch, sh[:16], dhSecret, link, false)
	keys.reader = br
	if expectServerSettings {
		rawSettings, err := keys.receiver.unseal(br)
		if err != nil {
			return tcpKeys{}, err
		}
		sr := bytes.NewReader(rawSettings)
		capVal, flow, linkCredit, native, err := readTCPSettings(sr)
		if err != nil || sr.Len() != 0 {
			return tcpKeys{}, errProtocol
		}
		keys.serverSettings = &tcpServerSettings{capVal, flow, linkCredit, native}
	}
	if earlySender != nil {
		if msg[1] != helloAccept {
			return tcpKeys{}, errProtocol
		}
		isPacket, isNative, allowFallback, packetAddr, target, initialBytes := extractEarlyMeta(early)
		keys.earlySent = true
		keys.earlyPacket = isPacket
		keys.earlyNative = isNative
		keys.earlyFallback = allowFallback
		keys.earlyPacketAddr = packetAddr
		keys.earlyTarget = target
		keys.earlyBytes = initialBytes
		return keys, nil
	} else if msg[1] != helloChallenge {
		return tcpKeys{}, errProtocol
	}
	h := blake3.Sum256(append(ch, sh[:]...))
	var finish [40]byte
	finish[0] = finishFrame
	binary.BigEndian.PutUint16(finish[6:], 32)
	copy(finish[8:], h[:])
	var flight3 bytes.Buffer
	if err := keys.sender.seal(&flight3, finish[:]); err != nil {
		return tcpKeys{}, err
	}
	if len(trailingClientFrames) > 0 {
		if err := keys.sender.seal(&flight3, trailingClientFrames); err != nil {
			return tcpKeys{}, err
		}
	}
	if err := writeAll(conn, flight3.Bytes()); err != nil {
		return tcpKeys{}, err
	}
	return keys, nil
}

func serverTCPHandshake(conn net.Conn, match PeerMatcher) (tcpKeys, PSKCredential, error) {
	return negotiateTCPServer(conn, match, nil)
}

type coldAcceptFunc func(PSKCredential, coldReplayID, int64, [16]byte, Request, bool) error

func negotiateTCPServer(conn net.Conn, match PeerMatcher, replay coldAcceptFunc) (tcpKeys, PSKCredential, error) {
	return negotiateTCPServerEx(context.Background(), conn, nil, match, nil, replay, nil)
}

// drainActiveProbe silently absorbs a bounded random amount of bytes and waits a bounded random
// interval on invalid/unauthenticated TCP handshakes to frustrate active probers while staying
// bounded and cancellable on server shutdown.
func drainActiveProbe(ctx context.Context, conn net.Conn, r io.Reader) {
	maxDelay := antiProbeMaxDelay
	if maxDelay <= 0 || ctx.Err() != nil {
		return
	}
	select {
	case activeProbeSlots <- struct{}{}:
		defer func() { <-activeProbeSlots }()
	default:
		return
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	budget := 256 + int(binary.BigEndian.Uint16(rnd[:2]))%3840
	minDelay := min(400*time.Millisecond, maxDelay)
	span := maxDelay - minDelay
	delay := minDelay
	if span > 0 {
		delay += time.Duration(binary.BigEndian.Uint16(rnd[2:4])) % span
	}
	deadline := time.Now().Add(delay)
	_ = conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	var sink [512]byte
	remaining := budget
	for remaining > 0 && time.Now().Before(deadline) && ctx.Err() == nil {
		chunk := min(len(sink), remaining)
		n, err := r.Read(sink[:chunk])
		remaining -= n
		if err != nil {
			break
		}
	}
	// If the prober already closed/stalled early, wait out a short jitter bounded by deadline & ctx.
	if rem := time.Until(deadline); rem > 0 && ctx.Err() == nil {
		timer := time.NewTimer(rem)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
}

func negotiateTCPServerEx(ctx context.Context, conn net.Conn, br *bufio.Reader, match PeerMatcher, verify func(PSKCredential) error, replay coldAcceptFunc, serverSettings []byte) (tcpKeys, PSKCredential, error) {
	r := io.Reader(conn)
	if br != nil {
		r = br
	}
	preAuthDeadline := preAuthReadTimeout
	if preAuthDeadline <= 0 || preAuthDeadline > timeout {
		preAuthDeadline = timeout
	}
	if err := conn.SetDeadline(time.Now().Add(preAuthDeadline)); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	defer conn.SetDeadline(time.Time{})
	var ch [clientHelloSize]byte
	if _, err := io.ReadFull(r, ch[:]); err != nil {
		// 0-byte TCP probes/healthchecks (io.EOF) and sockets that already stalled the full
		// pre-auth deadline do not need an additional silent drain window.
		if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) {
			drainActiveProbe(ctx, conn, r)
		}
		return tcpKeys{}, PSKCredential{}, err
	}
	clientSalt := ch[:16]
	p, ok := match(clientSalt, ch[16:24])
	if !ok {
		drainActiveProbe(ctx, conn, r)
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	material := helloMaterial(p, clientSalt)
	aead := aesGCM(derive("OProto v1 client hello key", material))
	var nonce [12]byte
	msg, err := aead.Open(nil, nonce[:], ch[24:], ch[:24])
	if err != nil || len(msg) != helloPlainSize || msg[0] != 1 || msg[1] != 1 || binary.BigEndian.Uint16(msg[2:]) > earlyRequest ||
		!currentHelloTime(msg[4:12]) || binary.BigEndian.Uint32(msg[28:32]) != 0 {
		drainActiveProbe(ctx, conn, r)
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	clientPub, err := ecdh.X25519().NewPublicKey(msg[32:64])
	if err != nil {
		drainActiveProbe(ctx, conn, r)
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	// Allocate the large per-link read buffer only after ClientHello authenticates.
	if br == nil {
		br = bufio.NewReaderSize(conn, currentTCPReadBufferSize())
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	if msg[3] == 0 && verify != nil {
		if err := verify(p); err != nil {
			return tcpKeys{}, PSKCredential{}, err
		}
	}
	link := [16]byte(msg[12:28])
	sPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	dhSecret, err := sPriv.ECDH(clientPub)
	if err != nil {
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	keys := makeTrafficKeys(material, ch[:], salt[:], dhSecret, link, true)
	keys.reader = br
	status := byte(helloChallenge)
	if msg[3] != 0 {
		status = helloReject
		if replay != nil {
			earlyReceiver := makeTrafficKeys(material, ch[:], nil, nil, link, true).receiver
			early, err := earlyReceiver.unseal(br)
			if err != nil || len(early) < 16 {
				return tcpKeys{}, PSKCredential{}, errProtocol
			}
			epoch := [16]byte(early[:16])
			early = early[16:]
			request, isPacket, valid := parseEarlyOpen(early)
			if !valid {
				return tcpKeys{}, PSKCredential{}, errProtocol
			}
			id := coldReplayID{p.Handle, [16]byte(clientSalt)}
			if replay(p, id, int64(binary.BigEndian.Uint64(msg[4:12])), epoch, request, isPacket) == nil {
				keys.early = early
				status = helloAccept
			}
		}
	}
	plain := helloPlain(status, link, sPriv.PublicKey().Bytes())
	keyInput, aad := serverHelloCipher(material, ch[:], salt[:])
	aead = aesGCM(derive("OProto v1 server hello key", keyInput))
	sh := aead.Seal(salt[:], nonce[:], plain[:], aad)
	if status == helloReject {
		if err := writeAll(conn, sh); err != nil {
			return tcpKeys{}, PSKCredential{}, err
		}
		return tcpKeys{}, PSKCredential{}, errColdReplayDisabled
	}
	var flight2 bytes.Buffer
	flight2.Grow(len(sh) + len(serverSettings) + recordOverhead)
	flight2.Write(sh)
	if len(serverSettings) > 0 {
		if err := keys.sender.seal(&flight2, serverSettings); err != nil {
			return tcpKeys{}, PSKCredential{}, err
		}
	}
	if err := writeAll(conn, flight2.Bytes()); err != nil {
		return tcpKeys{}, PSKCredential{}, err
	}
	if status == helloAccept {
		return keys, p, nil
	}
	finish, err := keys.receiver.unseal(br)
	h := blake3.Sum256(append(ch[:], sh...))
	if err != nil || len(finish) != 40 || finish[0] != finishFrame || finish[1] != 0 || binary.BigEndian.Uint32(finish[2:]) != 0 ||
		binary.BigEndian.Uint16(finish[6:]) != 32 || subtle.ConstantTimeCompare(finish[8:], h[:]) != 1 {
		return tcpKeys{}, PSKCredential{}, errProtocol
	}
	return keys, p, nil
}

func validEarlyOpen(raw []byte) bool {
	_, _, ok := parseEarlyOpen(raw)
	return ok
}

func parseEarlyOpen(raw []byte) (Request, bool, bool) {
	if len(raw) == 0 || len(raw) > recordMax {
		return Request{}, false, false
	}
	r := bytes.NewReader(raw)
	if _, _, _, _, err := readTCPSettings(r); err != nil {
		return Request{}, false, false
	}
	f, err := readFrame(r)
	if err != nil || r.Len() != 0 || f.kind != open || f.id != 1 || len(f.body) < 20 {
		return Request{}, false, false
	}
	isStream := f.body[16] == 1 && f.body[17] == 0 && f.body[19] == 0
	isPacket := f.body[16] == 2 && (f.body[17] == 2 || f.body[17] == 3) && (f.body[19] == 0 || f.body[19] == openFlagPacketAddr)
	if !isStream && !isPacket {
		return Request{}, false, false
	}
	request, initial, err := parseNativeOpen(f.body)
	if err != nil || request.Route == 0 || request.Grant == 0 {
		return Request{}, false, false
	}
	if isStream && len(initial) > 4096 || isPacket && len(initial) != 0 {
		return Request{}, false, false
	}
	return request, isPacket, true
}
