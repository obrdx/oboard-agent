// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

const (
	dataFrame                 = 6
	finFrame                  = 8
	maxDataFrame              = 10
	initialFlowCredit         = 1 << 20
	maxFlowCredit             = 4 << 20
	initialLinkCredit         = 32 << 20
	maxLinkCredit             = 64 << 20
	tcpReadBufferSize         = 256 << 10
	smallChunkCoalesceLimit   = 256
	smallChunkCoalesceBufSize = 4096
	nativeQueuePackets        = 256
	nativeQueueFlowBytes      = 256 << 10
	nativeQueueLinkBytes      = 2 << 20
	uotQueuePackets           = 128
	uotQueueFlowBytes         = 256 << 10
)

type tcpMemoryLimits struct {
	initialFlowCredit uint64
	maxFlowCredit     uint64
	initialLinkCredit uint64
	maxLinkCredit     uint64
	readBufferSize    int
	maxPendingAuth    int
	maxServerLinks    int
}

var (
	standardTCPMemoryLimits = tcpMemoryLimits{
		initialFlowCredit: initialFlowCredit,
		maxFlowCredit:     maxFlowCredit,
		initialLinkCredit: initialLinkCredit,
		maxLinkCredit:     maxLinkCredit,
		readBufferSize:    tcpReadBufferSize,
		maxPendingAuth:    128,
		maxServerLinks:    maxServerTCPLinks,
	}
	compactTCPMemoryLimits = tcpMemoryLimits{
		initialFlowCredit: 512 << 10,
		maxFlowCredit:     1 << 20,
		initialLinkCredit: 8 << 20,
		maxLinkCredit:     16 << 20,
		readBufferSize:    64 << 10,
		maxPendingAuth:    64,
		maxServerLinks:    256,
	}
	microTCPMemoryLimits = tcpMemoryLimits{
		initialFlowCredit: 256 << 10,
		maxFlowCredit:     512 << 10,
		initialLinkCredit: 4 << 20,
		maxLinkCredit:     8 << 20,
		readBufferSize:    32 << 10,
		maxPendingAuth:    32,
		maxServerLinks:    128,
	}
	activeTCPMemoryLimits atomic.Pointer[tcpMemoryLimits]
)

// SetMemoryProfile tunes default OProto TCP flow/link windows, per-link read buffers,
// and server concurrency caps for the host memory class ("micro", "compact", or default/standard).
func SetMemoryProfile(class string) {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case "micro":
		activeTCPMemoryLimits.Store(&microTCPMemoryLimits)
	case "compact":
		activeTCPMemoryLimits.Store(&compactTCPMemoryLimits)
	default:
		activeTCPMemoryLimits.Store(&standardTCPMemoryLimits)
	}
}

func currentTCPMemoryLimits() tcpMemoryLimits {
	if p := activeTCPMemoryLimits.Load(); p != nil {
		return *p
	}
	return standardTCPMemoryLimits
}

func currentTCPReadBufferSize() int {
	return currentTCPMemoryLimits().readBufferSize
}

var (
	errTCPLinkCapacity       = errors.New("OProto TCP link capacity exhausted")
	errRetryCredit           = errors.New("retry flow credit")
	tcpKeepaliveInterval     = 25 * time.Second
	tcpKeepaliveTimeout      = 10 * time.Second
	tcpClientIdleLinkTimeout = 120 * time.Second
	tcpServerIdleLinkTimeout = 180 * time.Second
	tcpIdleUDPFlowTimeout    = 120 * time.Second
	gracefulDrainTimeout     = 2 * time.Second
)

type TCPLink struct {
	nativeUDP *nativeUDPLink
	closeUDP  bool
	net.Conn
	br                                 *bufio.Reader
	sender, receiver                   *recordDirection
	pendingEarly                       *pendingEarlyHandshake
	earlyReady                         chan struct{}
	pendingHub                         *NativeUDPHub
	pendingExpected                    netip.AddrPort
	pendingOwnUDP                      bool
	muxOff                             bool
	uotDedicated                       bool
	shaper                             *trafficShaper
	readBuf                            *buf.Buffer
	sendScratch                        []byte
	writeMu                            sync.Mutex
	mu                                 sync.Mutex
	flows                              map[uint32]*TCPFlow
	closed                             bool
	draining                           bool
	changed                            chan struct{}
	closeCh                            chan struct{}
	next, last                         uint32
	capacity                           int
	sendLimit, sendBytes               uint64
	recvLimit, recvBytes, recvConsumed uint64
	recvWindow, maxRecvWindow          uint64
	flowCredit                         uint64
	nativeQueued                       int
	lastActivity                       atomic.Int64
	idleSince                          time.Time
	pingPending                        bool
	pingSentAt                         time.Time
	pingNonce                          [8]byte
	onClose                            func()
	handler                            TCPHandler
	allow                              func(Request, bool) (string, bool)
}

type TCPHandler func(context.Context, *TCPFlow, Request)

type queuedTCPPacket struct {
	body   []byte
	viaTCP bool
}

type TCPFlow struct {
	native                             bool
	allowFallback                      bool
	preferTCPUntil                     time.Time
	responded                          bool
	respondedFast                      atomic.Bool
	resultDone                         chan struct{}
	resultOK                           bool
	packet                             bool
	packetAddr                         bool
	packetAllow                        func(string) bool
	quicMode                           string
	server                             bool
	packets                            []queuedTCPPacket
	packetBytes                        int
	nativePacketBytes                  int
	tcpPacketBytes                     int
	packetWake                         chan struct{}
	readWake                           chan struct{}
	writeWake                          chan struct{}
	target                             packetAddress
	packetLimit                        uint16
	packetReady                        bool
	link                               *TCPLink
	id                                 uint32
	chunks                             []*buf.Buffer
	chunkHead                          int
	chunkBytes                         int
	sendMu                             sync.Mutex
	burstBytes                         uint64
	lastWrite                          time.Time
	lastActive                         atomic.Int64
	readDeadline, writeDeadline        pipe.Deadline
	sendLimit, sendBytes               uint64
	recvLimit, recvBytes, recvConsumed uint64
	recvWindow, maxRecvWindow          uint64
	localFinal, remoteFinal, aborted   bool
	flowCtx                            context.Context
	flowCancel                         context.CancelFunc
	openResult                         chan bool
	openErrCode                        uint16
	reportOnce                         sync.Once
	reportErr                          error
}

func tcpSettings(capacity int, native bool) frame {
	mem := currentTCPMemoryLimits()
	f := settingsFrame(uint64(capacity), false)
	binary.BigEndian.PutUint64(f.body[14:22], uint64(capacity))
	binary.BigEndian.PutUint64(f.body[24:32], mem.initialFlowCredit)
	binary.BigEndian.PutUint64(f.body[34:42], mem.initialLinkCredit)
	if native {
		binary.BigEndian.PutUint64(f.body[54:62], 1)
		binary.BigEndian.PutUint64(f.body[64:72], 1)
	}
	return f
}

func readTCPSettings(r io.Reader) (int, uint64, uint64, bool, error) {
	f, err := readFrame(r)
	if err != nil || f.kind != settings || f.id != 0 || len(f.body) < 2 ||
		len(f.body) != 2+10*int(binary.BigEndian.Uint16(f.body)) {
		return 0, 0, 0, false, errProtocol
	}
	maxCap, flow, link := uint64(maxFlows), uint64(initialFlowCredit), uint64(initialLinkCredit)
	var udp, channels uint64
	seen := map[uint16]bool{}
	for b := f.body[2:]; len(b) > 0; b = b[10:] {
		id, v := binary.BigEndian.Uint16(b), binary.BigEndian.Uint64(b[2:])
		if seen[id] || (id < 1 || id > 9) && id&0x8000 == 0 {
			return 0, 0, 0, false, errProtocol
		}
		seen[id] = true
		switch id {
		case 1:
			maxCap = v
		case 3:
			flow = v
		case 4:
			link = v
		case 6:
			udp = v
		case 7:
			channels = v
		}
	}
	if flow < 16384 || link < 16384 {
		return 0, 0, 0, false, errProtocol
	}
	return int(min(maxCap, maxFlows)), flow, link, udp == 1 && channels > 0, nil
}

func wrapEarlyBuffer(raw []byte) *buf.Buffer {
	if len(raw) == 0 {
		return nil
	}
	b := buf.NewSize(len(raw))
	_, _ = b.Write(raw)
	return b
}

func startTCPLink(ctx context.Context, socket net.Conn, k tcpKeys, handler TCPHandler, allow func(Request) bool, hub *NativeUDPHub, expected netip.AddrPort, ownUDP bool) (*TCPLink, error) {
	var auth func(Request, bool) (string, bool)
	if allow != nil {
		auth = func(r Request, _ bool) (string, bool) { return "", allow(r) }
	}
	return startTCPLinkEx(ctx, socket, k, handler, auth, hub, expected, ownUDP, false, false, nil)
}

func startTCPLinkEx(ctx context.Context, socket net.Conn, k tcpKeys, handler TCPHandler, allow func(Request, bool) (string, bool), hub *NativeUDPHub, expected netip.AddrPort, ownUDP bool, muxOff bool, pipelinedOpen bool, shaper *trafficShaper) (*TCPLink, error) {
	if shaper == nil {
		cfg, _ := resolveShaping(nil)
		shaper = newTrafficShaper(cfg)
	}
	if tc, ok := socket.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	mem := currentTCPMemoryLimits()
	br := k.reader
	if br == nil {
		br = bufio.NewReaderSize(socket, mem.readBufferSize)
	}
	l := &TCPLink{
		Conn:          socket,
		br:            br,
		sender:        k.sender,
		receiver:      k.receiver,
		shaper:        shaper,
		muxOff:        muxOff,
		readBuf:       wrapEarlyBuffer(k.early),
		flows:         make(map[uint32]*TCPFlow),
		changed:       make(chan struct{}),
		closeCh:       make(chan struct{}),
		next:          1,
		handler:       handler,
		allow:         allow,
		recvLimit:     mem.initialLinkCredit,
		recvWindow:    mem.initialLinkCredit,
		maxRecvWindow: mem.maxLinkCredit,
	}
	l.lastActivity.Store(time.Now().UnixNano())

	// Non-blocking client 0-RTT startup: ServerHello + Server SETTINGS arrive in readLoop,
	// upgrading both directions to X25519 PFS before any post-OPEN frames are transmitted.
	if k.pendingEarly != nil {
		if handler != nil {
			l.releaseReadBuf()
			return nil, errProtocol
		}
		l.pendingEarly = k.pendingEarly
		l.earlyReady = make(chan struct{})
		l.pendingHub = hub
		l.pendingExpected = expected
		l.pendingOwnUDP = ownUDP
		l.capacity = 1
		l.flowCredit = 16384
		l.sendLimit = 16384
		f := l.newFlow(1)
		f.packet = k.earlyPacket
		f.native = k.earlyNative
		f.allowFallback = k.earlyFallback
		f.packetAddr = k.earlyPacketAddr
		if f.packet {
			f.packetWake = make(chan struct{}, 1)
			f.target = packetAddress(k.earlyTarget)
		}
		f.sendLimit = 16384
		f.sendBytes = k.earlyBytes
		l.sendBytes = k.earlyBytes
		l.next = 3
		stop := context.AfterFunc(ctx, func() { _ = l.Close() })
		go func() { defer stop(); defer l.Close(); l.readLoop(ctx) }()
		go l.maintain(ctx)
		return l, nil
	}

	if k.earlySent {
		if handler != nil {
			l.releaseReadBuf()
			return nil, errProtocol
		}
		f := l.newFlow(1)
		f.packet = k.earlyPacket
		f.native = k.earlyNative
		f.allowFallback = k.earlyFallback
		f.packetAddr = k.earlyPacketAddr
		if f.packet {
			f.packetWake = make(chan struct{}, 1)
			f.target = packetAddress(k.earlyTarget)
		}
		f.sendLimit = 16384
		f.sendBytes = k.earlyBytes
		l.sendBytes = k.earlyBytes
		l.next = 3
	}

	var native bool
	if handler == nil && k.serverSettings != nil {
		// Pipelined challenge client: Server SETTINGS already parsed in Flight 2,
		// and Client SETTINGS (+ optional OPEN) already sent in Flight 3.
		l.capacity = k.serverSettings.capacity
		if muxOff {
			l.capacity = min(l.capacity, 1)
		}
		l.flowCredit = k.serverSettings.flowCredit
		l.sendLimit = k.serverSettings.linkCredit
		native = k.serverSettings.nativeUDP
		if pipelinedOpen {
			f := l.newFlow(1)
			f.sendLimit = l.flowCredit
			l.next = 3
		}
	} else {
		_ = socket.SetDeadline(time.Now().Add(timeout))
		capacity := 0
		if handler != nil {
			capacity = maxFlows
		}
		if handler == nil && !k.earlySent {
			if err := l.send(tcpSettings(capacity, hub != nil)); err != nil {
				l.releaseReadBuf()
				return nil, err
			}
		}
		var err error
		l.capacity, l.flowCredit, l.sendLimit, native, err = readTCPSettings(recordReader{l})
		if err != nil {
			l.releaseReadBuf()
			return nil, err
		}
		if k.earlySent {
			l.flows[1].sendLimit = l.flowCredit
		}
		// Only send Server SETTINGS here when it was not already sent in Flight 2.
		if handler != nil && k.serverSettings == nil {
			if err = l.send(tcpSettings(capacity, hub != nil && native)); err != nil {
				l.releaseReadBuf()
				return nil, err
			}
		}
		_ = socket.SetDeadline(time.Time{})
	}

	if native && hub != nil {
		l.nativeUDP = newNativeUDPLink(l, hub, k.udp, expected, handler == nil)
		l.closeUDP = ownUDP
		go l.nativeUDP.run(ctx)
	} else if ownUDP && hub != nil {
		_ = hub.Close()
	}
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	go func() { defer stop(); defer l.Close(); l.readLoop(ctx) }()
	go l.maintain(ctx)
	return l, nil
}

// OpenTCPLink authenticates a native TCP client connection by pipelined challenge and FINISH.
func OpenTCPLink(ctx context.Context, socket net.Conn, credential PSKCredential) (*TCPLink, error) {
	return openTCPLink(ctx, socket, credential, nil, netip.AddrPort{}, false, nil, nil)
}

func openTCPLink(ctx context.Context, socket net.Conn, credential PSKCredential, hub *NativeUDPHub, expected netip.AddrPort, muxOff bool, request *Request, shaper *trafficShaper) (*TCPLink, error) {
	br := bufio.NewReaderSize(socket, currentTCPReadBufferSize())
	trailing := appendFrame(nil, tcpSettings(0, hub != nil))
	pipelinedOpen := false
	if request != nil {
		body, err := nativeOpen(*request, false, false, false)
		if err != nil {
			_ = socket.Close()
			if hub != nil {
				_ = hub.Close()
			}
			return nil, err
		}
		trailing = appendFrame(trailing, frame{open, 1, body})
		pipelinedOpen = true
	}
	keys, err := negotiateTCPClientEx(socket, br, credential, nil, [16]byte{}, true, trailing)
	if err == nil {
		var l *TCPLink
		l, err = startTCPLinkEx(ctx, socket, keys, nil, nil, hub, expected, hub != nil, muxOff, pipelinedOpen, shaper)
		if err == nil {
			return l, nil
		}
	}
	_ = socket.Close()
	if hub != nil {
		_ = hub.Close()
	}
	return nil, err
}

type routeGrantKey struct {
	route, grant uint64
}

type TCPPeer struct {
	Credential PSKCredential
	Target     string
	Policies   map[routeGrantKey]TargetPolicy
}

func (p TCPPeer) authorize(r Request, isDatagram bool) (string, bool) {
	if len(p.Policies) > 0 {
		policy, ok := p.Policies[routeGrantKey{r.Route, r.Grant}]
		if !ok || !policy.AllowRequest(r.Target, isDatagram) {
			return "", false
		}
		return policy.RouteTag, true
	}
	if r.Route == p.Credential.Route && r.Grant == p.Credential.Grant && r.Target == p.Target {
		return "", true
	}
	return "", false
}

// ServeTCPLink serves a single transport connection using explicitly provisioned credentials.
func ServeTCPLink(ctx context.Context, socket net.Conn, peers map[[8]byte]TCPPeer, handler TCPHandler, hubs ...*NativeUDPHub) error {
	return serveTCPLinkStore(ctx, socket, NewTCPPeerStore(peers), handler, nil, nil, hubs...)
}

func serveTCPLink(ctx context.Context, socket net.Conn, peers map[[8]byte]TCPPeer, handler TCPHandler, authority *ManagedAuthority, shaper *trafficShaper, hubs ...*NativeUDPHub) error {
	return serveTCPLinkStore(ctx, socket, NewTCPPeerStore(peers), handler, authority, shaper, hubs...)
}

func serveTCPLinkStore(ctx context.Context, socket net.Conn, store *TCPPeerStore, handler TCPHandler, authority *ManagedAuthority, shaper *trafficShaper, hubs ...*NativeUDPHub) error {
	return serveTCPLinkWithAuthGate(ctx, socket, store, handler, authority, shaper, nil, hubs...)
}

func serveTCPLinkWithAuthGate(ctx context.Context, socket net.Conn, store *TCPPeerStore, handler TCPHandler, authority *ManagedAuthority, shaper *trafficShaper, pendingAuth chan struct{}, hubs ...*NativeUDPHub) error {
	defer socket.Close()
	var hub *NativeUDPHub
	if len(hubs) != 0 {
		hub = hubs[0]
	}
	if handler == nil || store == nil {
		return errProtocol
	}
	authorize := func(p PSKCredential, r Request, isDatagram bool) (string, bool) {
		return store.Authorize(p.Handle, r, isDatagram)
	}
	var verify func(PSKCredential) error
	var accept coldAcceptFunc
	if authority != nil {
		verify = func(p PSKCredential) error {
			return authority.verify(ctx, p.Handle)
		}
		accept = func(p PSKCredential, id coldReplayID, stamp int64, epoch [16]byte, req Request, isPacket bool) error {
			if epoch == [16]byte{} {
				return errProtocol
			}
			if _, ok := authorize(p, req, isPacket); !ok {
				return errProtocol
			}
			return authority.accept(ctx, id, stamp, epoch)
		}
	}
	if pendingAuth != nil {
		select {
		case pendingAuth <- struct{}{}:
		default:
			return errProtocol
		}
	}
	srvSettings := appendFrame(nil, tcpSettings(maxFlows, hub != nil))
	keys, credential, err := negotiateTCPServerEx(ctx, socket, nil, store.Match, verify, accept, srvSettings)
	if pendingAuth != nil {
		<-pendingAuth
	}
	if err != nil {
		return err
	}
	// Mark that Flight 2 already transmitted Server SETTINGS so startTCPLinkEx does not duplicate it.
	keys.serverSettings = &tcpServerSettings{}
	l, err := startTCPLinkEx(ctx, socket, keys, handler, func(r Request, isDatagram bool) (string, bool) {
		return authorize(credential, r, isDatagram)
	}, hub, netip.AddrPort{}, false, false, false, shaper)
	if err != nil {
		return err
	}
	store.registerLink(credential.Handle, credential.Key, l)
	defer store.unregisterLink(l)
	select {
	case <-l.closeCh:
		return nil
	case <-ctx.Done():
		_ = l.Drain(gracefulDrainTimeout)
		return ctx.Err()
	}
}

func (l *TCPLink) touchActivity() {
	l.lastActivity.Store(time.Now().UnixNano())
}

func (l *TCPLink) waitEarlyReady() error {
	if l.earlyReady == nil {
		return nil
	}
	select {
	case <-l.earlyReady:
		return nil
	case <-l.closeCh:
		return net.ErrClosed
	}
}

// Drain marks the link draining, sends GOAWAY (0x12) so the peer stops opening new flows,
// waits up to grace for active flows to finish, and then closes the underlying connection.
func (l *TCPLink) Drain(grace time.Duration) error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	wasDraining := l.draining
	l.draining = true
	lastID := l.last
	if l.handler == nil && l.next >= 2 {
		lastID = l.next - 2
	}
	l.signalLocked()
	l.mu.Unlock()

	if !wasDraining {
		_ = l.send(frame{goAway, 0, goAwayBody(0, lastID)})
	}
	if grace > 0 {
		deadline := time.NewTimer(grace)
		defer deadline.Stop()
		for {
			l.mu.Lock()
			if l.closed || len(l.flows) == 0 {
				l.mu.Unlock()
				break
			}
			ch := l.changed
			l.mu.Unlock()
			select {
			case <-ch:
			case <-l.closeCh:
				return nil
			case <-deadline.C:
				return l.Close()
			}
		}
	}
	return l.Close()
}

// maintain drives active PING/PONG dead-peer detection, idle UDP flow reaping, and idle link cleanup.
func (l *TCPLink) maintain(ctx context.Context) {
	kaInterval := tcpKeepaliveInterval
	kaTimeout := tcpKeepaliveTimeout
	udpIdle := tcpIdleUDPFlowTimeout
	linkIdle := tcpClientIdleLinkTimeout
	if l.handler != nil {
		linkIdle = tcpServerIdleLinkTimeout
	}
	step := 5 * time.Second
	for _, d := range []time.Duration{kaInterval / 2, kaTimeout / 2, udpIdle / 2, linkIdle / 2} {
		if d > 0 && d < step {
			step = d
		}
	}
	if step < 10*time.Millisecond {
		step = 10 * time.Millisecond
	}
	tick := time.NewTicker(step)
	defer tick.Stop()

	for {
		select {
		case <-l.closeCh:
			return
		case <-ctx.Done():
			return
		case now := <-tick.C:
			var expiredUDP []*TCPFlow
			var sendPing []byte
			shouldClose := false

			l.mu.Lock()
			if l.closed {
				l.mu.Unlock()
				return
			}
			// 1. Reap idle UDP flows (matching QUIC datagramSet.reap semantics).
			if udpIdle > 0 {
				for _, f := range l.flows {
					if f.packet && !f.aborted {
						if last := f.lastActive.Load(); last > 0 && now.Sub(time.Unix(0, last)) >= udpIdle {
							expiredUDP = append(expiredUDP, f)
						}
					}
				}
			}
			// 2. Idle link detection when zero active flows exist.
			if len(l.flows) == 0 {
				if l.idleSince.IsZero() {
					l.idleSince = now
				} else if linkIdle > 0 && now.Sub(l.idleSince) >= linkIdle {
					shouldClose = true
				}
			} else {
				l.idleSince = time.Time{}
			}
			// 3. Active PING / zombie half-open link detection (only after early handshake completes).
			if !shouldClose && l.pendingEarly == nil {
				if l.pingPending {
					if kaTimeout > 0 && now.Sub(l.pingSentAt) >= kaTimeout {
						shouldClose = true
					}
				} else if kaInterval > 0 {
					lastAct := time.Unix(0, l.lastActivity.Load())
					if now.Sub(lastAct) >= kaInterval {
						var nonce [8]byte
						if _, err := rand.Read(nonce[:]); err == nil {
							l.pingPending = true
							l.pingSentAt = now
							l.pingNonce = nonce
							sendPing = nonce[:]
						}
					}
				}
			}
			l.mu.Unlock()

			for _, f := range expiredUDP {
				_ = f.Close()
			}
			if shouldClose {
				_ = l.Close()
				return
			}
			if len(sendPing) == 8 {
				if err := l.send(frame{pingFrame, 0, sendPing}); err != nil {
					_ = l.Close()
					return
				}
			}
		}
	}
}

func (l *TCPLink) Stats() LinkStats {
	if l.shaper == nil {
		return LinkStats{}
	}
	return l.shaper.stats()
}

func (l *TCPLink) signalLocked() { close(l.changed); l.changed = make(chan struct{}) }

func (l *TCPLink) releaseReadBuf() {
	if l.readBuf != nil {
		l.readBuf.Release()
		l.readBuf = nil
	}
}

func (l *TCPLink) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	for _, f := range l.flows {
		f.discardLocked()
		f.signalReadLocked()
		f.signalWriteLocked()
		f.signalPacketLocked()
	}
	if l.closeCh != nil {
		close(l.closeCh)
	}
	if l.changed != nil {
		l.signalLocked()
	}
	native := l.nativeUDP
	closeUDP := l.closeUDP
	pendingHub := l.pendingHub
	pendingOwnUDP := l.pendingOwnUDP
	onClose := l.onClose
	l.pendingHub = nil
	l.onClose = nil
	l.mu.Unlock()
	if onClose != nil {
		onClose()
	}
	if native != nil {
		native.close()
		if closeUDP {
			_ = native.hub.Close()
		}
	} else if pendingOwnUDP && pendingHub != nil {
		_ = pendingHub.Close()
	}
	return l.Conn.Close()
}

type recordReader struct{ l *TCPLink }

func (l *TCPLink) loadRecord() error {
	if l.readBuf != nil && !l.readBuf.IsEmpty() {
		return nil
	}
	l.releaseReadBuf()
	b, err := l.receiver.unsealBuffer(l.br)
	if err == nil {
		l.readBuf = b
	}
	return err
}

func (r recordReader) Read(b []byte) (int, error) {
	if err := r.l.loadRecord(); err != nil {
		return 0, err
	}
	n, _ := r.l.readBuf.Read(b)
	if r.l.readBuf.IsEmpty() {
		r.l.releaseReadBuf()
	}
	return n, nil
}

// nextFrame borrows a complete frame from the current record buffer or spans records via recordReader.
func (l *TCPLink) nextFrame() (frame, error) {
	if err := l.loadRecord(); err != nil {
		return frame{}, err
	}
	b := l.readBuf.Bytes()
	if len(b) >= 8 {
		end := 8 + int(binary.BigEndian.Uint16(b[6:8]))
		if end <= len(b) {
			if b[1] != 0 {
				return frame{}, errProtocol
			}
			f := frame{b[0], binary.BigEndian.Uint32(b[2:6]), b[8:end]}
			l.readBuf.Advance(end)
			return f, nil
		}
	}
	return readFrame(recordReader{l})
}

func (l *TCPLink) newFlow(id uint32) *TCPFlow {
	mem := currentTCPMemoryLimits()
	f := &TCPFlow{
		link:          l,
		id:            id,
		readWake:      make(chan struct{}, 1),
		writeWake:     make(chan struct{}, 1),
		readDeadline:  pipe.MakeDeadline(),
		writeDeadline: pipe.MakeDeadline(),
		sendLimit:     l.flowCredit,
		recvLimit:     mem.initialFlowCredit,
		recvWindow:    mem.initialFlowCredit,
		maxRecvWindow: mem.maxFlowCredit,
		openResult:    make(chan bool, 1),
		resultDone:    make(chan struct{}),
	}
	f.lastActive.Store(time.Now().UnixNano())
	l.flows[id] = f
	l.idleSince = time.Time{}
	return f
}

func (l *TCPLink) send(f frame) error {
	if err := l.waitEarlyReady(); err != nil {
		return err
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	return l.sendLocked(f)
}

func (l *TCPLink) sendLocked(f frame) error {
	if len(f.body)+8 <= recordMax {
		if l.sender.needsRekey(1, uint64(len(f.body)+8)) {
			if err := l.sender.sendRekey(l.Conn); err != nil {
				_ = l.Close()
				return err
			}
		}
		wireLen, err := l.sender.sealSingleFrame(l.Conn, f.kind, f.id, f.body, 0)
		if err != nil {
			_ = l.Close()
			return err
		}
		l.touchActivity()
		if l.shaper != nil {
			l.shaper.recordSend(0, wireLen, 0)
		}
		return nil
	}
	wire := appendFrame(l.sendScratch[:0], f)
	l.sendScratch = wire
	blocks := uint64((len(wire) + recordMax - 1) / recordMax)
	if l.sender.needsRekey(blocks, uint64(len(wire))) {
		if err := l.sender.sendRekey(l.Conn); err != nil {
			_ = l.Close()
			return err
		}
	}
	for len(wire) > 0 {
		size := min(len(wire), recordMax)
		if err := l.sender.seal(l.Conn, wire[:size]); err != nil {
			_ = l.Close()
			return err
		}
		l.touchActivity()
		if l.shaper != nil {
			l.shaper.recordSend(0, size+recordOverhead, 0)
		}
		wire = wire[size:]
	}
	return nil
}

// sendCredits coalesces flow and link MAX_DATA updates into a single encrypted record.
func (l *TCPLink) sendCredits(flowID uint32, flowCredit, linkCredit uint64) {
	if flowCredit == 0 && linkCredit == 0 {
		return
	}
	if l.waitEarlyReady() != nil {
		return
	}
	var raw [32]byte
	n := 0
	if flowCredit > 0 {
		raw[n], raw[n+1] = maxDataFrame, 0
		binary.BigEndian.PutUint32(raw[n+2:n+6], flowID)
		binary.BigEndian.PutUint16(raw[n+6:n+8], 8)
		binary.BigEndian.PutUint64(raw[n+8:n+16], flowCredit)
		n += 16
	}
	if linkCredit > 0 {
		raw[n], raw[n+1] = maxDataFrame, 0
		binary.BigEndian.PutUint32(raw[n+2:n+6], 0)
		binary.BigEndian.PutUint16(raw[n+6:n+8], 8)
		binary.BigEndian.PutUint64(raw[n+8:n+16], linkCredit)
		n += 16
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if l.sender.needsRekey(1, uint64(n)) {
		if err := l.sender.sendRekey(l.Conn); err != nil {
			_ = l.Close()
			return
		}
	}
	if err := l.sender.seal(l.Conn, raw[:n]); err != nil {
		_ = l.Close()
		return
	}
	l.touchActivity()
	if l.shaper != nil {
		l.shaper.recordSend(0, n+recordOverhead, 0)
	}
}

func nativeOpen(r Request, packet, native, allowFallback bool) ([]byte, error) {
	if !packet && r.PacketAddr {
		return nil, errors.New("OProto packet address mode is only valid for datagram flows")
	}
	b, err := openBody(r, 0)
	if err == nil {
		if packet {
			b[16], b[17] = 2, 2
			if native {
				if allowFallback {
					b[17] = 3
				} else {
					b[17] = 1
				}
			}
			if r.PacketAddr {
				b[19] = openFlagPacketAddr
			} else {
				b[19] = 0
			}
		} else {
			b[16], b[17], b[19] = 1, 0, 0
		}
	}
	return b, err
}

func parseNativeOpen(b []byte) (Request, []byte, error) {
	if len(b) < 20 || b[18] == 0 {
		return Request{}, nil, errProtocol
	}
	var packetAddr bool
	switch {
	case b[16] == 1 && b[17] == 0 && b[19] == 0:
	case b[16] == 2 && (b[17] == 1 || b[17] == 2 || b[17] == 3) && (b[19] == 0 || b[19] == openFlagPacketAddr):
		packetAddr = b[19] == openFlagPacketAddr
	default:
		return Request{}, nil, errProtocol
	}
	target, initial, err := parseTarget(b[20:])
	if err != nil || len(initial) > 4096 || b[16] == 2 && len(initial) != 0 {
		return Request{}, nil, errProtocol
	}
	target, err = CanonicalTarget(target)
	if err != nil {
		return Request{}, nil, errProtocol
	}
	return Request{Route: binary.BigEndian.Uint64(b), Grant: binary.BigEndian.Uint64(b[8:]), HopLimit: b[18], Target: target, PacketAddr: packetAddr}, initial, nil
}

func (l *TCPLink) Open(ctx context.Context, r Request) (*TCPFlow, error) {
	return l.openFlow(ctx, r, false, false, false)
}

func (l *TCPLink) openPacket(ctx context.Context, r Request, native, allowFallback bool) (*TCPFlow, error) {
	f, err := l.openFlow(ctx, r, true, native, allowFallback)
	if err != nil {
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case ok := <-f.openResult:
		if ok {
			return f, nil
		}
		l.mu.Lock()
		code := f.openErrCode
		l.mu.Unlock()
		_ = f.Close()
		if code == openErrUDPUnsupported {
			return nil, ErrDownstreamUDPUnsupported
		}
		return nil, errors.New("OProto UoT open rejected")
	case <-l.closeCh:
		_ = f.Close()
		return nil, net.ErrClosed
	case <-wait.Done():
		_ = f.Close()
		return nil, wait.Err()
	}
}

func (l *TCPLink) openFlow(ctx context.Context, r Request, packet, native, allowFallback bool) (*TCPFlow, error) {
	body, err := nativeOpen(r, packet, native, allowFallback)
	if err != nil {
		return nil, err
	}
	if err = l.waitEarlyReady(); err != nil {
		return nil, err
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	l.mu.Lock()
	if l.closed || l.draining || l.handler != nil || len(l.flows) >= l.capacity || l.next >= ^uint32(0)-2 {
		l.mu.Unlock()
		return nil, errTCPLinkCapacity
	}
	id := l.next
	l.next += 2
	flow := l.newFlow(id)
	flow.packet, flow.native, flow.allowFallback = packet, native, allowFallback
	flow.packetAddr = packet && r.PacketAddr
	if packet {
		flow.packetWake = make(chan struct{}, 1)
		target, _ := CanonicalTarget(r.Target)
		flow.target = packetAddress(target)
	}
	l.mu.Unlock()
	if err = l.sendLocked(frame{open, id, body}); err != nil {
		return nil, err
	}
	return flow, nil
}

func (l *TCPLink) readLoop(ctx context.Context) {
	defer l.releaseReadBuf()
	if l.pendingEarly != nil {
		pfsSender, pfsReceiver, udpRoot, srvSettings, err := completeEarlyClient(l.Conn, l.br, l.pendingEarly)
		if err != nil {
			return
		}
		l.writeMu.Lock()
		l.sender = pfsSender
		l.writeMu.Unlock()
		l.receiver = pfsReceiver
		l.touchActivity()
		l.mu.Lock()
		l.pendingEarly = nil
		if l.closed {
			l.mu.Unlock()
			return
		}
		capVal := srvSettings.capacity
		if l.muxOff {
			capVal = min(capVal, 1)
		}
		l.capacity = capVal
		l.flowCredit = srvSettings.flowCredit
		if srvSettings.linkCredit > l.sendLimit {
			l.sendLimit = srvSettings.linkCredit
		}
		if f1 := l.flows[1]; f1 != nil {
			if srvSettings.flowCredit > f1.sendLimit {
				f1.sendLimit = srvSettings.flowCredit
			}
			f1.signalWriteLocked()
		}
		hub := l.pendingHub
		expected := l.pendingExpected
		ownUDP := l.pendingOwnUDP
		l.pendingHub = nil
		if srvSettings.nativeUDP && hub != nil {
			l.nativeUDP = newNativeUDPLink(l, hub, udpRoot, expected, true)
			l.closeUDP = ownUDP
			go l.nativeUDP.run(ctx)
		} else if ownUDP && hub != nil {
			_ = hub.Close()
		}
		if l.earlyReady != nil {
			close(l.earlyReady)
		}
		l.signalLocked()
		l.mu.Unlock()
	}

	for {
		// Fast zero-copy path for single DATA records (optionally followed by one PADDING frame).
		if l.readBuf == nil || l.readBuf.IsEmpty() {
			l.releaseReadBuf()
			b, err := l.receiver.unsealBuffer(l.br)
			if err != nil {
				return
			}
			l.touchActivity()
			raw := b.Bytes()
			if len(raw) >= 8 && raw[0] == dataFrame && raw[1] == 0 {
				bodyLen := int(binary.BigEndian.Uint16(raw[6:8]))
				end := 8 + bodyLen
				if end == len(raw) {
					flowID := binary.BigEndian.Uint32(raw[2:6])
					b.Advance(8)
					if !l.handleDataBuffer(flowID, b) {
						return
					}
					continue
				}
				if end < len(raw) {
					tail := raw[end:]
					if len(tail) >= 8 && tail[0] == paddingFrame && tail[1] == 0 && binary.BigEndian.Uint32(tail[2:6]) == 0 &&
						8+int(binary.BigEndian.Uint16(tail[6:8])) == len(tail) {
						flowID := binary.BigEndian.Uint32(raw[2:6])
						b.Advance(8)
						b.Truncate(bodyLen)
						if !l.handleDataBuffer(flowID, b) {
							return
						}
						continue
					}
				}
			}
			l.readBuf = b
		}

		f, err := l.nextFrame()
		if err != nil {
			return
		}
		switch f.kind {
		case udpChannelFrame:
			if l.nativeUDP == nil || !l.nativeUDP.control(f) {
				return
			}
		case datagramLimitFrame:
			if f.id == 0 || len(f.body) != 2 || binary.BigEndian.Uint16(f.body) == 0 {
				return
			}
			l.mu.Lock()
			if flow := l.flows[f.id]; flow != nil && flow.native && !flow.allowFallback {
				flow.packetLimit = binary.BigEndian.Uint16(f.body)
			}
			l.mu.Unlock()
		case rekeyFrame:
			if l.readBuf != nil && !l.readBuf.IsEmpty() || l.receiver.receiveRekey(f) != nil {
				return
			}
		case goAway:
			if f.id != 0 || len(f.body) != 6 {
				return
			}
			l.mu.Lock()
			l.draining = true
			l.signalLocked()
			l.mu.Unlock()
		case open:
			if !l.handleOpen(ctx, f) {
				return
			}
		case dataFrame, datagramFrame, finFrame, resetFrame, closeFrame, maxDataFrame, openOK, openErr:
			if !l.handleFlowFrame(f) {
				return
			}
		case pingFrame:
			if f.id != 0 || len(f.body) != 8 {
				return
			}
			go func(nonce []byte) {
				_ = l.send(frame{pongFrame, 0, nonce})
			}(bytes.Clone(f.body))
		case pongFrame:
			if f.id != 0 || len(f.body) != 8 {
				return
			}
			l.mu.Lock()
			if l.pingPending && bytes.Equal(f.body, l.pingNonce[:]) {
				l.pingPending = false
			}
			l.mu.Unlock()
		case paddingFrame:
			if f.id != 0 {
				return
			}
		default:
			if f.kind < 0x80 {
				return
			}
		}
	}
}

// handleDataBuffer transfers ownership of a zero-copy unsealed DATA buffer directly to the target flow.
func (l *TCPLink) handleDataBuffer(flowID uint32, b *buf.Buffer) bool {
	size := uint64(b.Len())
	l.mu.Lock()
	s := l.flows[flowID]
	if s == nil || s.remoteFinal || s.packet || size > recordMax-8 ||
		s.recvBytes+size > s.recvLimit || l.recvBytes+size > l.recvLimit {
		l.mu.Unlock()
		b.Release()
		return false
	}
	s.recvBytes += size
	l.recvBytes += size
	var linkCredit uint64
	if s.aborted {
		b.Release()
		l.recvConsumed += size
		linkCredit = l.renewLinkLocked()
	} else if size == 0 {
		b.Release()
	} else {
		if size <= smallChunkCoalesceLimit && s.chunkCountLocked() > 0 {
			tailIdx := len(s.chunks) - 1
			tail := s.chunks[tailIdx]
			if tail.FreeLen() >= int(size)+recordRearHeadroom {
				_, _ = tail.Write(b.Bytes())
				b.Release()
			} else if tail.Len() <= smallChunkCoalesceLimit {
				merged := buf.NewSize(recordFrontHeadroom + smallChunkCoalesceBufSize + recordRearHeadroom)
				merged.Resize(recordFrontHeadroom, 0)
				_, _ = merged.Write(tail.Bytes())
				_, _ = merged.Write(b.Bytes())
				tail.Release()
				b.Release()
				s.chunks[tailIdx] = merged
			} else {
				s.chunks = append(s.chunks, b)
			}
		} else {
			s.chunks = append(s.chunks, b)
		}
		s.chunkBytes += int(size)
		s.signalReadLocked()
	}
	l.mu.Unlock()
	if linkCredit != 0 {
		go l.sendCredits(0, 0, linkCredit)
	}
	return true
}

func (l *TCPLink) handleOpen(ctx context.Context, f frame) bool {
	if l.handler == nil || f.id%2 != 1 {
		return false
	}
	r, initial, err := parseNativeOpen(f.body)
	if err != nil {
		return false
	}
	isPacket := f.body[16] == 2
	isNative := isPacket && (f.body[17] == 1 || f.body[17] == 3)
	allowFallback := isPacket && f.body[17] == 3
	l.mu.Lock()
	if f.id <= l.last {
		l.mu.Unlock()
		return false
	}
	l.last = f.id
	// Reserve bounded terminal state even for denied requests; optimistic DATA may already be in flight.
	if len(l.flows) >= maxFlows*2 {
		l.mu.Unlock()
		return false
	}
	routeTag, allowed := l.allow(r, isPacket)
	admitted := !l.draining && len(l.flows) < maxFlows && allowed
	r.RouteTag = routeTag
	flow := l.newFlow(f.id)
	flow.server = true
	flow.packet = isPacket
	flow.packetAddr = isPacket && r.PacketAddr
	flow.native = isNative
	flow.allowFallback = allowFallback
	if flow.packet {
		flow.packetWake = make(chan struct{}, 1)
		flow.target = packetAddress(r.Target)
		flow.packetLimit = uint16(min(65507, l.flowCredit, l.sendLimit))
		if flow.packetAddr {
			routeID, grantRef, hopLimit := r.Route, r.Grant, r.HopLimit
			flow.packetAllow = func(dst string) bool {
				_, ok := l.allow(Request{Route: routeID, Grant: grantRef, HopLimit: hopLimit, Target: dst}, true)
				return ok
			}
		}
	}
	if flow.native && !flow.allowFallback {
		size := 0
		if l.nativeUDP != nil {
			size = l.nativeUDP.limit()
		}
		admitted = admitted && size > 0
		flow.packetLimit = uint16(size)
	}
	if !flow.receiveLocked(initial) {
		l.mu.Unlock()
		return false
	}
	var flowCtx context.Context
	var flowCancel context.CancelFunc
	if admitted {
		flowCtx, flowCancel = context.WithCancel(ctx)
		flow.flowCtx = flowCtx
		flow.flowCancel = flowCancel
	}
	l.mu.Unlock()
	if !admitted {
		go func() { _ = flow.HandshakeFailure(errors.New("OProto request denied")); _ = flow.Close() }()
	} else {
		// flowCtx is owned by the flow's lifetime (cancelled in discardLocked / removeIfDoneLocked / parent ctx)
		// because callers such as sing-box RouteConnectionEx hand off the flow asynchronously and return immediately.
		go l.handler(flowCtx, flow, r)
	}
	return true
}

func (l *TCPLink) handleFlowFrame(f frame) bool {
	l.mu.Lock()
	if f.kind == maxDataFrame && f.id == 0 {
		if len(f.body) != 8 {
			l.mu.Unlock()
			return false
		}
		l.sendLimit = max(l.sendLimit, binary.BigEndian.Uint64(f.body))
		for _, flow := range l.flows {
			flow.signalWriteLocked()
		}
		l.mu.Unlock()
		return true
	}
	s := l.flows[f.id]
	if s == nil {
		ok := f.kind == maxDataFrame && len(f.body) == 8 && f.id%2 == 1 && (f.id < l.next || f.id <= l.last)
		l.mu.Unlock()
		return ok
	}
	var linkCredit uint64
	switch f.kind {
	case dataFrame, datagramFrame:
		if s.remoteFinal || (s.native && !s.allowFallback) || s.packet != (f.kind == datagramFrame) || !s.packet && len(f.body) > recordMax-8 ||
			s.packet && (!s.packetReady || len(f.body) > int(s.packetLimit)) || !s.receiveLocked(f.body) {
			l.mu.Unlock()
			return false
		}
		// If peer sent a normal-sized datagram over TCP on an auto-fallback flow, mirror replies
		// over TCP briefly so asymmetric or sudden UDP blackholes recover in 0 ms.
		if f.kind == datagramFrame && s.native && s.allowFallback {
			nativeLim := 0
			if l.nativeUDP != nil {
				nativeLim = l.nativeUDP.limit()
			}
			if nativeLim == 0 || len(f.body) <= nativeLim {
				s.preferTCPUntil = time.Now().Add(5 * time.Second)
			}
		}
		if s.aborted || s.packet {
			linkCredit = l.renewLinkLocked()
		}
	case maxDataFrame:
		if len(f.body) != 8 {
			l.mu.Unlock()
			return false
		}
		s.sendLimit = max(s.sendLimit, binary.BigEndian.Uint64(f.body))
		s.signalWriteLocked()
	case openOK:
		if s.remoteFinal || l.handler != nil || len(f.body) != 2 || s.responded {
			l.mu.Unlock()
			return false
		}
		size := binary.BigEndian.Uint16(f.body)
		if s.packet != (size != 0) || uint64(size) > min(65507, l.flowCredit, l.sendLimit) {
			l.mu.Unlock()
			return false
		}
		if s.packet {
			s.packetLimit = size
			s.packetReady = true
		}
		s.responded = true
		s.resultOK = true
		close(s.resultDone)
		select {
		case s.openResult <- true:
		default:
			l.mu.Unlock()
			return false
		}
	case openErr, finFrame, resetFrame, closeFrame:
		if f.kind == finFrame && s.packet || f.kind == closeFrame && !s.packet {
			l.mu.Unlock()
			return false
		}
		body := f.body
		if f.kind != finFrame {
			if len(body) != 10 {
				l.mu.Unlock()
				return false
			}
			body = body[2:]
		}
		if len(body) != 8 || binary.BigEndian.Uint64(body) != s.recvBytes || s.remoteFinal {
			l.mu.Unlock()
			return false
		}
		s.remoteFinal = true
		s.signalReadLocked()
		s.signalPacketLocked()
		if f.kind != finFrame {
			if f.kind == openErr {
				if l.handler != nil || s.responded || binary.BigEndian.Uint64(body) != 0 {
					l.mu.Unlock()
					return false
				}
				s.openErrCode = binary.BigEndian.Uint16(f.body[:2])
				s.responded = true
				close(s.resultDone)
				select {
				case s.openResult <- false:
				default:
				}
			}
			if f.kind != closeFrame || len(s.packets) == 0 {
				s.discardLocked()
			}
			s.signalWriteLocked()
			linkCredit = l.renewLinkLocked()
			if f.kind == closeFrame || s.packet {
				go s.finish(closeFrame, 0)
			} else {
				go s.finish(resetFrame, 0xf)
			}
		}
		s.removeIfDoneLocked()
	}
	l.mu.Unlock()
	if linkCredit != 0 {
		go l.sendCredits(0, 0, linkCredit)
	}
	return true
}

func (f *TCPFlow) receiveLocked(b []byte) bool {
	size := uint64(len(b))
	l := f.link
	if f.recvBytes+size > f.recvLimit || l.recvBytes+size > l.recvLimit {
		return false
	}
	f.recvBytes += size
	l.recvBytes += size
	if f.aborted {
		l.recvConsumed += size
	} else if f.packet {
		if f.packetReady {
			f.lastActive.Store(time.Now().UnixNano())
			if len(f.packets) < uotQueuePackets && f.tcpPacketBytes+len(b) <= uotQueueFlowBytes {
				f.packets = append(f.packets, queuedTCPPacket{body: bytes.Clone(b), viaTCP: true})
				f.tcpPacketBytes += len(b)
				f.packetBytes += len(b)
				f.signalPacketLocked()
			} else {
				l.recvConsumed += size
				f.recvConsumed += size
				if flowCredit := f.renewFlowLocked(); flowCredit != 0 {
					go l.sendCredits(f.id, flowCredit, 0)
				}
			}
		}
	} else if len(b) > 0 {
		chunk := buf.NewSize(recordFrontHeadroom + len(b) + recordRearHeadroom)
		chunk.Resize(recordFrontHeadroom, 0)
		_, _ = chunk.Write(b)
		f.chunks = append(f.chunks, chunk)
		f.chunkBytes += len(b)
		f.signalReadLocked()
	}
	return true
}

func (f *TCPFlow) renewFlowLocked() uint64 {
	if f.remoteFinal || f.recvLimit-f.recvConsumed > f.recvWindow/2 {
		return 0
	}
	limit := f.maxRecvWindow
	if limit == 0 {
		limit = maxFlowCredit
	}
	if f.recvConsumed >= f.recvWindow*2 && f.recvWindow < limit {
		f.recvWindow = min(f.recvWindow*2, limit)
	}
	f.recvLimit = f.recvConsumed + f.recvWindow
	return f.recvLimit
}

func (l *TCPLink) renewLinkLocked() uint64 {
	if l.recvLimit-l.recvConsumed > l.recvWindow/2 {
		return 0
	}
	limit := l.maxRecvWindow
	if limit == 0 {
		limit = maxLinkCredit
	}
	if l.recvConsumed >= l.recvWindow*2 && l.recvWindow < limit {
		l.recvWindow = min(l.recvWindow*2, limit)
	}
	l.recvLimit = l.recvConsumed + l.recvWindow
	return l.recvLimit
}

func (f *TCPFlow) signalReadLocked() {
	if f.readWake == nil {
		return
	}
	select {
	case f.readWake <- struct{}{}:
	default:
	}
}

func (f *TCPFlow) signalWriteLocked() {
	if f.writeWake == nil {
		return
	}
	select {
	case f.writeWake <- struct{}{}:
	default:
	}
}

func (f *TCPFlow) signalPacketLocked() {
	if f.packetWake == nil {
		return
	}
	select {
	case f.packetWake <- struct{}{}:
	default:
	}
}

func (f *TCPFlow) IsDatagram() bool    { return f.packet }
func (f *TCPFlow) HasPacketAddr() bool { return f.packetAddr }

func (f *TCPFlow) FrontHeadroom() int { return recordFrontHeadroom }
func (f *TCPFlow) RearHeadroom() int  { return recordRearHeadroom }
func (f *TCPFlow) WriterMTU() int {
	if f.link != nil && f.link.shaper != nil {
		return f.link.shaper.cfg.maxRecordSize - 8
	}
	return recordMax - 8
}

// CreateReadWaiter enables sing-box zero-copy buffer handoff for STREAM flows.
func (f *TCPFlow) CreateReadWaiter() (N.ReadWaiter, bool) {
	if f.packet {
		return nil, false
	}
	return &tcpFlowReadWaiter{flow: f}, true
}

// CreateVectorisedReadWaiter enables batched zero-copy buffer handoff + writev in sing-box.
func (f *TCPFlow) CreateVectorisedReadWaiter() (N.VectorisedReadWaiter, bool) {
	if f.packet {
		return nil, false
	}
	return &tcpFlowReadWaiter{flow: f}, true
}

type tcpFlowReadWaiter struct {
	flow    *TCPFlow
	options N.ReadWaitOptions
	batch   []*buf.Buffer
}

func (w *tcpFlowReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	w.options = options
	return false
}

func (f *TCPFlow) chunkCountLocked() int {
	return len(f.chunks) - f.chunkHead
}

func (f *TCPFlow) compactChunksLocked() {
	if f.chunkHead == len(f.chunks) {
		f.chunks = f.chunks[:0]
		f.chunkHead = 0
		return
	}
	if f.chunkHead >= 32 && f.chunkHead*2 >= len(f.chunks) {
		n := copy(f.chunks, f.chunks[f.chunkHead:])
		clear(f.chunks[n:])
		f.chunks = f.chunks[:n]
		f.chunkHead = 0
	}
}

func (w *tcpFlowReadWaiter) WaitReadBuffers() ([]*buf.Buffer, error) {
	f := w.flow
	l := f.link
	maxBatch := w.options.BatchSize
	if maxBatch <= 0 {
		maxBatch = 8
	}
	for {
		l.mu.Lock()
		if f.aborted || l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		if avail := f.chunkCountLocked(); avail > 0 {
			count := min(avail, maxBatch)
			if cap(w.batch) < count {
				w.batch = make([]*buf.Buffer, count)
			}
			out := w.batch[:count]
			var consumed int
			for i := 0; i < count; i++ {
				idx := f.chunkHead + i
				chunk := f.chunks[idx]
				out[i] = chunk
				f.chunks[idx] = nil
				consumed += chunk.Len()
			}
			f.chunkHead += count
			f.compactChunksLocked()
			if f.chunkCountLocked() > 0 {
				f.signalReadLocked()
			}
			f.chunkBytes -= consumed
			f.recvConsumed += uint64(consumed)
			l.recvConsumed += uint64(consumed)
			flowCredit := f.renewFlowLocked()
			linkCredit := l.renewLinkLocked()
			f.removeIfDoneLocked()
			l.mu.Unlock()
			l.sendCredits(f.id, flowCredit, linkCredit)
			if w.options.NeedHeadroom() {
				for i, chunk := range out {
					out[i] = w.options.Copy(chunk)
				}
			}
			return out, nil
		}
		if f.remoteFinal {
			l.mu.Unlock()
			return nil, io.EOF
		}
		l.mu.Unlock()
		select {
		case <-f.readWake:
		case <-l.closeCh:
			return nil, net.ErrClosed
		case <-f.readDeadline.Wait():
			return nil, os.ErrDeadlineExceeded
		}
	}
}

func (w *tcpFlowReadWaiter) WaitReadBuffer() (*buf.Buffer, error) {
	f := w.flow
	l := f.link
	for {
		l.mu.Lock()
		if f.aborted || l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		if f.chunkCountLocked() > 0 {
			chunk := f.chunks[f.chunkHead]
			f.chunks[f.chunkHead] = nil
			f.chunkHead++
			f.compactChunksLocked()
			if f.chunkCountLocked() > 0 {
				f.signalReadLocked()
			}
			n := chunk.Len()
			f.chunkBytes -= n
			f.recvConsumed += uint64(n)
			l.recvConsumed += uint64(n)
			flowCredit := f.renewFlowLocked()
			linkCredit := l.renewLinkLocked()
			f.removeIfDoneLocked()
			l.mu.Unlock()
			l.sendCredits(f.id, flowCredit, linkCredit)
			if w.options.NeedHeadroom() {
				chunk = w.options.Copy(chunk)
			}
			return chunk, nil
		}
		if f.remoteFinal {
			l.mu.Unlock()
			return nil, io.EOF
		}
		l.mu.Unlock()
		select {
		case <-f.readWake:
		case <-l.closeCh:
			return nil, net.ErrClosed
		case <-f.readDeadline.Wait():
			return nil, os.ErrDeadlineExceeded
		}
	}
}

// ReadCached implements sing N.CachedReader so early OPEN payload can ride immediately into downstream hops.
func (f *TCPFlow) ReadCached() *buf.Buffer {
	if f.packet {
		return nil
	}
	l := f.link
	l.mu.Lock()
	if f.aborted || l.closed || f.chunkCountLocked() == 0 {
		l.mu.Unlock()
		return nil
	}
	chunk := f.chunks[f.chunkHead]
	f.chunks[f.chunkHead] = nil
	f.chunkHead++
	f.compactChunksLocked()
	if f.chunkCountLocked() > 0 {
		f.signalReadLocked()
	}
	n := chunk.Len()
	f.chunkBytes -= n
	f.recvConsumed += uint64(n)
	l.recvConsumed += uint64(n)
	flowCredit := f.renewFlowLocked()
	linkCredit := l.renewLinkLocked()
	f.removeIfDoneLocked()
	l.mu.Unlock()
	l.sendCredits(f.id, flowCredit, linkCredit)
	return chunk
}

func (f *TCPFlow) ReadBuffer(buffer *buf.Buffer) error {
	n, err := f.Read(buffer.FreeBytes())
	if err != nil {
		return err
	}
	buffer.Truncate(n)
	return nil
}

func (f *TCPFlow) ReadFrom(p []byte) (int, net.Addr, error) {
	if !f.packetAddr {
		b, err := f.popPacket()
		if err != nil {
			return 0, nil, err
		}
		if len(b) > len(p) {
			return 0, nil, io.ErrShortBuffer
		}
		return copy(p, b), f.target, nil
	}
	for {
		b, err := f.popPacket()
		if err != nil {
			return 0, nil, err
		}
		addr, canonical, payload, err := decodePacketBody(b, f.packetAllow != nil)
		if err != nil {
			continue
		}
		if f.packetAllow != nil && !f.packetAllow(canonical) {
			continue
		}
		if len(payload) > len(p) {
			return 0, nil, io.ErrShortBuffer
		}
		return copy(p, payload), addr, nil
	}
}

func (f *TCPFlow) WriteTo(p []byte, addr net.Addr) (int, error) {
	if f.packetAddr {
		if !f.server && f.quicMode == QuicModeReject && isAddrPort443(addr, f.target) {
			return len(p), nil
		}
		dropOnUoT := !f.server && f.quicMode == QuicModeRejectOnUoT && isAddrPort443(addr, f.target)
		wire, err := encodePacketBody(addr, f.target, p)
		if err != nil {
			return 0, err
		}
		if err := f.writeWirePacket(wire, dropOnUoT); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if addr != nil {
		target, err := CanonicalTarget(addr.String())
		if err != nil || target != string(f.target) {
			return 0, errors.New("OProto UoT cannot change the authorized destination")
		}
	}
	if err := f.writeWirePacket(p, false); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *TCPFlow) Read(p []byte) (int, error) {
	if f.packet {
		n, _, err := f.ReadFrom(p)
		return n, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	l := f.link
	for {
		l.mu.Lock()
		if f.aborted || l.closed {
			l.mu.Unlock()
			return 0, net.ErrClosed
		}
		if f.chunkCountLocked() > 0 {
			var n int
			for n < len(p) && f.chunkCountLocked() > 0 {
				chunk := f.chunks[f.chunkHead]
				copied := copy(p[n:], chunk.Bytes())
				chunk.Advance(copied)
				n += copied
				f.chunkBytes -= copied
				if chunk.IsEmpty() {
					chunk.Release()
					f.chunks[f.chunkHead] = nil
					f.chunkHead++
				}
			}
			f.compactChunksLocked()
			if f.chunkCountLocked() > 0 {
				f.signalReadLocked()
			}
			f.recvConsumed += uint64(n)
			l.recvConsumed += uint64(n)
			flowCredit := f.renewFlowLocked()
			linkCredit := l.renewLinkLocked()
			f.removeIfDoneLocked()
			l.mu.Unlock()
			l.sendCredits(f.id, flowCredit, linkCredit)
			return n, nil
		}
		if f.remoteFinal {
			l.mu.Unlock()
			return 0, io.EOF
		}
		l.mu.Unlock()
		select {
		case <-f.readWake:
		case <-l.closeCh:
			return 0, net.ErrClosed
		case <-f.readDeadline.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// A chained receiver can start forwarding the upload while its downstream
// OPEN is pending. Its response direction begins with OPEN_OK.
func (f *TCPFlow) waitOpenReply() error {
	l := f.link
	if l.handler == nil || f.respondedFast.Load() {
		return nil
	}
	for {
		l.mu.Lock()
		ready, closed := f.responded, f.aborted || f.localFinal || l.closed
		l.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		if ready {
			return nil
		}
		select {
		case <-f.writeWake:
		case <-l.closeCh:
			return net.ErrClosed
		case <-f.writeDeadline.Wait():
			return os.ErrDeadlineExceeded
		}
	}
}

func (f *TCPFlow) sleepPacing(delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-f.link.closeCh:
		return net.ErrClosed
	case <-f.writeDeadline.Wait():
		return os.ErrDeadlineExceeded
	}
}

func (f *TCPFlow) WriteVectorised(buffers []*buf.Buffer) error {
	defer func() {
		for _, b := range buffers {
			if b != nil {
				b.Release()
			}
		}
	}()
	if len(buffers) == 0 {
		return nil
	}
	if f.packet || len(buffers) == 1 {
		for i, b := range buffers {
			if b == nil {
				continue
			}
			buffers[i] = nil
			if err := f.WriteBuffer(b); err != nil {
				return err
			}
		}
		return nil
	}
	if err := f.waitOpenReply(); err != nil {
		return err
	}
	l := f.link
	shaper := l.shaper
	if shaper.pacingEnabled() {
		for i, b := range buffers {
			if b == nil {
				continue
			}
			buffers[i] = nil
			if err := f.WriteBuffer(b); err != nil {
				return err
			}
		}
		return nil
	}

	f.sendMu.Lock()
	defer f.sendMu.Unlock()

	now := time.Now()
	idle := !f.lastWrite.IsZero() && now.Sub(f.lastWrite) > shapingIdleReset
	if idle {
		f.burstBytes = 0
	}
	maxChunk := shaper.maxDataPayload(f.burstBytes, idle)
	var totalBytes uint64
	var nonEmpty int
	canBatch := true
	for _, b := range buffers {
		if b == nil || b.IsEmpty() {
			continue
		}
		nonEmpty++
		if canBatch {
			if b.Len() > maxChunk || b.Start() < recordFrontHeadroom || b.FreeLen() < recordRearHeadroom {
				canBatch = false
			} else {
				totalBytes += uint64(b.Len())
			}
		}
	}
	if nonEmpty == 0 {
		return nil
	}
	if canBatch {
		if err := l.waitEarlyReady(); err != nil {
			return err
		}
		l.writeMu.Lock()
		l.mu.Lock()
		if f.localFinal || f.aborted || l.closed {
			l.mu.Unlock()
			l.writeMu.Unlock()
			return net.ErrClosed
		}
		avail := min(f.sendLimit-f.sendBytes, l.sendLimit-l.sendBytes)
		if totalBytes <= avail {
			f.sendBytes += totalBytes
			l.sendBytes += totalBytes
			l.mu.Unlock()

			var padStack [16]int
			var pads []int
			var totalPad uint64
			var paddedCount uint64
			if shaper.paddingEnabled() {
				if len(buffers) <= len(padStack) {
					pads = padStack[:len(buffers)]
				} else {
					pads = make([]int, len(buffers))
				}
				for i, b := range buffers {
					if b == nil || b.IsEmpty() {
						continue
					}
					maxInPlace := min(shaper.cfg.maxRecordSize, 8+b.Len()+b.FreeLen()-recordRearHeadroom)
					if pad := shaper.choosePaddingBytesLocked(8+b.Len(), maxInPlace); pad >= 8 {
						pads[i] = pad
						totalPad += uint64(pad)
						paddedCount++
					}
				}
			}
			if l.sender.needsRekey(uint64(nonEmpty), totalBytes+uint64(nonEmpty)*8+totalPad) {
				if err := l.sender.sendRekey(l.Conn); err != nil {
					l.writeMu.Unlock()
					_ = l.Close()
					return err
				}
			}
			var vec net.Buffers
			var stackVec [16][]byte
			if nonEmpty <= len(stackVec) {
				vec = stackVec[:0]
			} else {
				vec = make(net.Buffers, 0, nonEmpty)
			}
			var wireTotal int
			for i, b := range buffers {
				if b == nil || b.IsEmpty() {
					continue
				}
				padBytes := 0
				if len(pads) > i {
					padBytes = pads[i]
				}
				wire, ok, err := l.sender.sealFrameInPlace(b, dataFrame, f.id, padBytes)
				if err != nil || !ok {
					l.writeMu.Unlock()
					_ = l.Close()
					if err != nil {
						return err
					}
					return errProtocol
				}
				vec = append(vec, wire)
				wireTotal += len(wire)
			}
			written, err := vec.WriteTo(l.Conn)
			l.writeMu.Unlock()
			if err == nil && written != int64(wireTotal) {
				err = io.ErrShortWrite
			}
			if err != nil {
				_ = l.Close()
				return err
			}
			l.touchActivity()
			shaper.payloadBytes.Add(totalBytes)
			shaper.wireBytes.Add(uint64(wireTotal))
			shaper.recordsSent.Add(uint64(nonEmpty))
			if totalPad > 0 {
				shaper.paddingBytes.Add(totalPad)
				shaper.shapedRecords.Add(paddedCount)
			}
			f.burstBytes += totalBytes
			f.lastWrite = time.Now()
			return nil
		}
		l.mu.Unlock()
		l.writeMu.Unlock()
	}

	// Fallback when credit is partial or buffers need splitting: delegate each buffer
	// directly while keeping sendMu held to prevent concurrent write reordering.
	for i, b := range buffers {
		if b == nil || b.IsEmpty() {
			continue
		}
		buffers[i] = nil
		if err := f.writeBufferLocked(b); err != nil {
			return err
		}
	}
	return nil
}

func (f *TCPFlow) WriteBuffer(buffer *buf.Buffer) error {
	if f.packet {
		defer buffer.Release()
		_, err := f.WriteTo(buffer.Bytes(), nil)
		return err
	}
	if buffer.IsEmpty() {
		buffer.Release()
		return nil
	}
	if err := f.waitOpenReply(); err != nil {
		buffer.Release()
		return err
	}
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	return f.writeBufferLocked(buffer)
}

func (f *TCPFlow) writeBufferLocked(buffer *buf.Buffer) error {
	defer buffer.Release()
	if buffer.IsEmpty() {
		return nil
	}
	l := f.link
	shaper := l.shaper

	now := time.Now()
	idle := !f.lastWrite.IsZero() && now.Sub(f.lastWrite) > shapingIdleReset
	if idle {
		f.burstBytes = 0
	}
	maxChunk := shaper.maxDataPayload(f.burstBytes, idle)

	// Zero-copy fast path when the entire buffer fits in one shaped record and credit is available.
	if buffer.Len() <= maxChunk {
		for {
			select {
			case <-f.writeDeadline.Wait():
				return os.ErrDeadlineExceeded
			default:
			}
			l.mu.Lock()
			if f.localFinal || f.aborted || l.closed {
				l.mu.Unlock()
				return net.ErrClosed
			}
			avail := min(f.sendLimit-f.sendBytes, l.sendLimit-l.sendBytes)
			if uint64(buffer.Len()) <= avail {
				n := buffer.Len()
				l.mu.Unlock()
				err := f.sendDataBufferLocked(buffer, n, time.Now())
				if errors.Is(err, errRetryCredit) {
					continue
				}
				if err != nil {
					return err
				}
				f.burstBytes += uint64(n)
				f.lastWrite = time.Now()
				return nil
			}
			if avail > 0 {
				l.mu.Unlock()
				break
			}
			l.mu.Unlock()
			select {
			case <-f.writeWake:
			case <-l.closeCh:
				return net.ErrClosed
			case <-f.writeDeadline.Wait():
				return os.ErrDeadlineExceeded
			}
		}
	}
	_, err := f.writeSliceLocked(buffer.Bytes())
	return err
}

func (f *TCPFlow) sendDataBufferLocked(buffer *buf.Buffer, payloadLen int, now time.Time) error {
	l := f.link
	if err := l.waitEarlyReady(); err != nil {
		return err
	}
	shaper := l.shaper
	// Compute and sleep any pacing delay BEFORE claiming sendBytes so deadline/cancel cannot desync framing counts.
	if shaper.pacingEnabled() {
		l.writeMu.Lock()
		estPad := 0
		if shaper.paddingEnabled() {
			estPad = min(shaper.cfg.maxPadBytes, max(0, shaper.cfg.maxRecordSize-(8+payloadLen)))
		}
		pace := shaper.paceDelayLocked(now, 8+payloadLen+estPad+recordOverhead, f.burstBytes < 16<<10)
		l.writeMu.Unlock()
		if pace > 0 {
			if err := f.sleepPacing(pace); err != nil {
				return err
			}
		}
	}
	l.writeMu.Lock()
	l.mu.Lock()
	if f.localFinal || f.aborted || l.closed {
		l.mu.Unlock()
		l.writeMu.Unlock()
		return net.ErrClosed
	}
	if uint64(payloadLen) > min(f.sendLimit-f.sendBytes, l.sendLimit-l.sendBytes) {
		l.mu.Unlock()
		l.writeMu.Unlock()
		return errRetryCredit
	}
	f.sendBytes += uint64(payloadLen)
	l.sendBytes += uint64(payloadLen)
	l.mu.Unlock()

	padBytes := 0
	if shaper.paddingEnabled() {
		padBytes = shaper.choosePaddingBytesLocked(8+payloadLen, shaper.cfg.maxRecordSize)
	}
	if l.sender.needsRekey(1, uint64(8+payloadLen+padBytes)) {
		if err := l.sender.sendRekey(l.Conn); err != nil {
			l.writeMu.Unlock()
			_ = l.Close()
			return err
		}
	}
	wireLen, err := l.sender.sealFrameBuffer(l.Conn, buffer, dataFrame, f.id, padBytes)
	l.writeMu.Unlock()
	if err != nil {
		_ = l.Close()
		return err
	}
	l.touchActivity()
	shaper.recordSend(payloadLen, wireLen, padBytes)
	return nil
}

func (f *TCPFlow) Write(p []byte) (int, error) {
	if f.packet {
		return f.WriteTo(p, nil)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := f.waitOpenReply(); err != nil {
		return 0, err
	}
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	return f.writeSliceLocked(p)
}

func (f *TCPFlow) writeSliceLocked(p []byte) (int, error) {
	l := f.link
	shaper := l.shaper
	var total int
	for len(p) > 0 {
		select {
		case <-f.writeDeadline.Wait():
			return total, os.ErrDeadlineExceeded
		default:
		}
		now := time.Now()
		idle := !f.lastWrite.IsZero() && now.Sub(f.lastWrite) > shapingIdleReset
		if idle {
			f.burstBytes = 0
		}
		maxChunk := uint64(shaper.maxDataPayload(f.burstBytes, idle))
		l.mu.Lock()
		if f.localFinal || f.aborted || l.closed {
			l.mu.Unlock()
			return total, net.ErrClosed
		}
		n := int(min(uint64(len(p)), maxChunk, f.sendLimit-f.sendBytes, l.sendLimit-l.sendBytes))
		if n != 0 {
			l.mu.Unlock()
			if err := l.waitEarlyReady(); err != nil {
				return total, err
			}
			// Sleep pacing BEFORE claiming sendBytes so deadline/close never desyncs flow byte counts.
			if shaper.pacingEnabled() {
				l.writeMu.Lock()
				estPad := 0
				if shaper.paddingEnabled() {
					estPad = min(shaper.cfg.maxPadBytes, max(0, shaper.cfg.maxRecordSize-(8+n)))
				}
				pace := shaper.paceDelayLocked(now, 8+n+estPad+recordOverhead, f.burstBytes < 16<<10)
				l.writeMu.Unlock()
				if pace > 0 {
					if err := f.sleepPacing(pace); err != nil {
						return total, err
					}
				}
			}
			l.writeMu.Lock()
			l.mu.Lock()
			if f.localFinal || f.aborted || l.closed {
				l.mu.Unlock()
				l.writeMu.Unlock()
				return total, net.ErrClosed
			}
			n = int(min(uint64(len(p)), maxChunk, f.sendLimit-f.sendBytes, l.sendLimit-l.sendBytes))
			if n == 0 {
				l.mu.Unlock()
				l.writeMu.Unlock()
				continue
			}
			f.sendBytes += uint64(n)
			l.sendBytes += uint64(n)
			l.mu.Unlock()

			padBytes := 0
			if shaper.paddingEnabled() {
				padBytes = shaper.choosePaddingBytesLocked(8+n, shaper.cfg.maxRecordSize)
			}
			if l.sender.needsRekey(1, uint64(8+n+padBytes)) {
				if err := l.sender.sendRekey(l.Conn); err != nil {
					l.writeMu.Unlock()
					_ = l.Close()
					return total, err
				}
			}
			wireLen, err := l.sender.sealSingleFrame(l.Conn, dataFrame, f.id, p[:n], padBytes)
			l.writeMu.Unlock()
			if err != nil {
				_ = l.Close()
				return total, err
			}
			l.touchActivity()
			shaper.recordSend(n, wireLen, padBytes)
			f.burstBytes += uint64(n)
			f.lastWrite = time.Now()
			total += n
			p = p[n:]
			continue
		}
		l.mu.Unlock()
		select {
		case <-f.writeWake:
		case <-l.closeCh:
			return total, net.ErrClosed
		case <-f.writeDeadline.Wait():
			return total, os.ErrDeadlineExceeded
		}
	}
	return total, nil
}

func (l *TCPLink) hasLiveFlowsLocked() bool {
	for _, f := range l.flows {
		if !(f.aborted && f.localFinal) {
			return true
		}
	}
	return false
}

func (f *TCPFlow) removeIfDoneLocked() {
	if f.localFinal && f.remoteFinal && f.chunkCountLocked() == 0 && len(f.packets) == 0 {
		if cancel := f.flowCancel; cancel != nil {
			f.flowCancel = nil
			cancel()
		}
		delete(f.link.flows, f.id)
		if len(f.link.flows) == 0 {
			f.link.signalLocked()
		}
	}
}

func (f *TCPFlow) discardLocked() {
	f.aborted = true
	if cancel := f.flowCancel; cancel != nil {
		f.flowCancel = nil
		cancel()
	}
	f.link.nativeQueued -= f.nativePacketBytes
	f.link.recvConsumed += uint64(f.chunkBytes + f.tcpPacketBytes)
	for i := f.chunkHead; i < len(f.chunks); i++ {
		f.chunks[i].Release()
		f.chunks[i] = nil
	}
	f.chunks = nil
	f.chunkHead = 0
	f.chunkBytes = 0
	f.packets = nil
	f.packetBytes = 0
	f.nativePacketBytes = 0
	f.tcpPacketBytes = 0
}

func (f *TCPFlow) finish(kind byte, code uint16) error {
	l := f.link
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	l.mu.Lock()
	if f.localFinal || l.closed {
		l.mu.Unlock()
		return nil
	}
	f.localFinal = true
	count := f.sendBytes
	f.removeIfDoneLocked()
	f.signalWriteLocked()
	l.mu.Unlock()
	var body []byte
	if kind != finFrame {
		body = binary.BigEndian.AppendUint16(nil, code)
	}
	return l.send(frame{kind, f.id, binary.BigEndian.AppendUint64(body, count)})
}

func (f *TCPFlow) CloseWrite() error {
	if f.packet {
		return f.Close()
	}
	if err := f.waitOpenReply(); err != nil {
		return err
	}
	return f.finish(finFrame, 0)
}

func (f *TCPFlow) Close() error {
	l := f.link
	l.mu.Lock()
	f.discardLocked()
	f.removeIfDoneLocked()
	credit := l.renewLinkLocked()
	f.signalReadLocked()
	f.signalWriteLocked()
	f.signalPacketLocked()
	l.mu.Unlock()
	l.sendCredits(0, 0, credit)
	if f.packet {
		return f.finish(closeFrame, 0)
	}
	return f.finish(resetFrame, 0xf)
}

func (f *TCPFlow) LocalAddr() net.Addr                { return f.link.LocalAddr() }
func (f *TCPFlow) RemoteAddr() net.Addr               { return f.link.RemoteAddr() }
func (f *TCPFlow) SetReadDeadline(t time.Time) error  { f.readDeadline.Set(t); return nil }
func (f *TCPFlow) SetWriteDeadline(t time.Time) error { f.writeDeadline.Set(t); return nil }
func (f *TCPFlow) SetDeadline(t time.Time) error {
	f.readDeadline.Set(t)
	f.writeDeadline.Set(t)
	return nil
}

func (f *TCPFlow) ConnHandshakeSuccess(remote net.Conn) error {
	if next, ok := remote.(*TCPFlow); ok && !next.packet {
		f.link.mu.Lock()
		closed := f.link.closed
		f.link.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		go func() {
			timer := time.NewTimer(timeout)
			defer timer.Stop()
			var flowDone <-chan struct{}
			if f.flowCtx != nil {
				flowDone = f.flowCtx.Done()
			}
			select {
			case <-next.resultDone:
				if next.resultOK {
					_ = f.ConnHandshakeSuccess(nil)
					return
				}
			case <-next.link.closeCh:
			case <-f.link.closeCh:
				return
			case <-flowDone:
				return
			case <-timer.C:
			}
			_ = f.HandshakeFailure(errors.New("OProto downstream open failed"))
			_ = f.Close()
		}()
		return nil
	}
	f.reportOnce.Do(func() {
		f.sendMu.Lock()
		defer f.sendMu.Unlock()
		l := f.link
		l.mu.Lock()
		closed := f.localFinal || f.aborted || l.closed
		l.mu.Unlock()
		if closed {
			f.reportErr = net.ErrClosed
			return
		}
		f.reportErr = l.send(frame{openOK, f.id, []byte{0, 0}})
		if f.reportErr == nil {
			l.mu.Lock()
			f.responded = true
			f.respondedFast.Store(true)
			f.signalWriteLocked()
			l.mu.Unlock()
		}
	})
	return f.reportErr
}

func (f *TCPFlow) HandshakeFailure(err error) error {
	code := openErrGeneric
	if f.packet && isUDPUnsupportedError(err) {
		code = openErrUDPUnsupported
	}
	f.reportOnce.Do(func() { f.reportErr = f.finish(openErr, code) })
	return f.reportErr
}

func (f *TCPFlow) popPacket() ([]byte, error) {
	if !f.packet {
		return nil, errProtocol
	}
	l := f.link
	for {
		l.mu.Lock()
		if f.aborted || l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		if len(f.packets) > 0 {
			pkt := f.packets[0]
			f.packets[0] = queuedTCPPacket{}
			f.packets = f.packets[1:]
			if len(f.packets) == 0 {
				f.packets = f.packets[:0]
			}
			b := pkt.body
			f.packetBytes -= len(b)
			if !pkt.viaTCP {
				f.nativePacketBytes -= len(b)
				l.nativeQueued -= len(b)
				if len(f.packets) != 0 {
					f.signalPacketLocked()
				}
				f.removeIfDoneLocked()
				l.mu.Unlock()
				return b, nil
			}
			f.tcpPacketBytes -= len(b)
			f.recvConsumed += uint64(len(b))
			l.recvConsumed += uint64(len(b))
			flowCredit := f.renewFlowLocked()
			linkCredit := l.renewLinkLocked()
			if len(f.packets) != 0 {
				f.signalPacketLocked()
			}
			f.removeIfDoneLocked()
			l.mu.Unlock()
			l.sendCredits(f.id, flowCredit, linkCredit)
			return b, nil
		}
		if f.remoteFinal {
			l.mu.Unlock()
			return nil, io.EOF
		}
		l.mu.Unlock()
		select {
		case <-f.packetWake:
		case <-l.closeCh:
			return nil, net.ErrClosed
		case <-f.readDeadline.Wait():
			return nil, os.ErrDeadlineExceeded
		}
	}
}

func (f *TCPFlow) popPacketBatch(max int) ([][]byte, error) {
	if !f.packet {
		return nil, errProtocol
	}
	if max <= 0 {
		max = 1
	}
	l := f.link
	for {
		l.mu.Lock()
		if f.aborted || l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		if len(f.packets) > 0 {
			count := min(len(f.packets), max)
			out := make([][]byte, 0, count)
			var tcpConsumed uint64
			for i := 0; i < count; i++ {
				pkt := f.packets[i]
				f.packets[i] = queuedTCPPacket{}
				b := pkt.body
				f.packetBytes -= len(b)
				if !pkt.viaTCP {
					f.nativePacketBytes -= len(b)
					l.nativeQueued -= len(b)
				} else {
					f.tcpPacketBytes -= len(b)
					tcpConsumed += uint64(len(b))
				}
				out = append(out, b)
			}
			f.packets = f.packets[count:]
			if len(f.packets) == 0 {
				f.packets = f.packets[:0]
			} else {
				f.signalPacketLocked()
			}
			var flowCredit, linkCredit uint64
			if tcpConsumed > 0 {
				f.recvConsumed += tcpConsumed
				l.recvConsumed += tcpConsumed
				flowCredit = f.renewFlowLocked()
				linkCredit = l.renewLinkLocked()
			}
			f.removeIfDoneLocked()
			l.mu.Unlock()
			if flowCredit > 0 || linkCredit > 0 {
				l.sendCredits(f.id, flowCredit, linkCredit)
			}
			return out, nil
		}
		if f.remoteFinal {
			l.mu.Unlock()
			return nil, io.EOF
		}
		l.mu.Unlock()
		select {
		case <-f.packetWake:
		case <-l.closeCh:
			return nil, net.ErrClosed
		case <-f.readDeadline.Wait():
			return nil, os.ErrDeadlineExceeded
		}
	}
}

// ReadPackets drains up to max queued UDP packets under a single lock acquisition and coalesces credit updates.
func (f *TCPFlow) ReadPackets(max int, alloc func(int) *buf.Buffer) ([]*buf.Buffer, []net.Addr, error) {
	for {
		rawBatch, err := f.popPacketBatch(max)
		if err != nil {
			return nil, nil, err
		}
		bufs := make([]*buf.Buffer, 0, len(rawBatch))
		addrs := make([]net.Addr, 0, len(rawBatch))
		for _, raw := range rawBatch {
			var addr net.Addr = f.target
			payload := raw
			if f.packetAddr {
				decodedAddr, canonical, decodedPayload, decErr := decodePacketBody(raw, f.packetAllow != nil)
				if decErr != nil {
					continue
				}
				if f.packetAllow != nil && !f.packetAllow(canonical) {
					continue
				}
				addr = decodedAddr
				payload = decodedPayload
			}
			b := alloc(len(payload))
			_, _ = b.Write(payload)
			bufs = append(bufs, b)
			addrs = append(addrs, addr)
		}
		if len(bufs) > 0 {
			return bufs, addrs, nil
		}
	}
}

func (f *TCPFlow) writeWirePacket(p []byte, dropOnUoT bool) error {
	if !f.packet {
		return errProtocol
	}
	f.lastActive.Store(time.Now().UnixNano())
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	l := f.link
	for {
		l.mu.Lock()
		if l.closed || f.aborted || f.localFinal || !f.packetReady {
			l.mu.Unlock()
			return net.ErrClosed
		}
		size := uint64(len(p))
		if size > uint64(f.packetLimit) {
			l.mu.Unlock()
			return errors.New("OProto UoT packet exceeds negotiated size")
		}
		if f.native {
			nativeUDP := l.nativeUDP
			allowFallback := f.allowFallback
			preferTCP := allowFallback && !f.preferTCPUntil.IsZero() && time.Now().Before(f.preferTCPUntil)
			l.mu.Unlock()
			if !preferTCP && nativeUDP != nil {
				err := nativeUDP.send(frame{datagramFrame, f.id, p})
				if err == nil {
					return nil
				}
				if !allowFallback {
					return err
				}
			} else if !allowFallback {
				return errNativeUDPUnavailable
			}
			if dropOnUoT {
				return nil
			}
			// Auto-mode seamless fallback: send via encrypted TCP UoT when native UDP is degraded or packet exceeds native MTU.
			l.mu.Lock()
			if l.closed || f.aborted || f.localFinal || !f.packetReady {
				l.mu.Unlock()
				return net.ErrClosed
			}
		} else if dropOnUoT {
			l.mu.Unlock()
			return nil
		}
		if size <= min(f.sendLimit-f.sendBytes, l.sendLimit-l.sendBytes) {
			f.sendBytes += size
			l.sendBytes += size
			l.mu.Unlock()
			if err := l.sendDatagramOverTCP(f.id, p); err != nil {
				return err
			}
			return nil
		}
		l.mu.Unlock()
		select {
		case <-f.writeWake:
		case <-l.closeCh:
			return net.ErrClosed
		case <-f.writeDeadline.Wait():
			return os.ErrDeadlineExceeded
		}
	}
}

func (l *TCPLink) sendDatagramOverTCP(flowID uint32, p []byte) error {
	if err := l.waitEarlyReady(); err != nil {
		return err
	}
	shaper := l.shaper
	if shaper != nil && shaper.paddingEnabled() && len(p)+8 <= recordMax {
		l.writeMu.Lock()
		padBytes := shaper.choosePaddingBytesLocked(8+len(p), shaper.cfg.maxRecordSize)
		if l.sender.needsRekey(1, uint64(8+len(p)+padBytes)) {
			if err := l.sender.sendRekey(l.Conn); err != nil {
				l.writeMu.Unlock()
				_ = l.Close()
				return err
			}
		}
		wireLen, err := l.sender.sealSingleFrame(l.Conn, datagramFrame, flowID, p, padBytes)
		l.writeMu.Unlock()
		if err != nil {
			_ = l.Close()
			return err
		}
		l.touchActivity()
		shaper.recordSend(len(p), wireLen, padBytes)
		return nil
	}
	return l.send(frame{datagramFrame, flowID, p})
}

func (f *TCPFlow) PacketConnHandshakeSuccess(downstream net.PacketConn) error {
	downstream = unwrapPacketConn(downstream)
	downstreamLimit := uint16(65507)
	if next, ok := downstream.(*TCPFlow); ok && next.packet {
		next.link.mu.Lock()
		downstreamLimit = next.packetLimit
		next.link.mu.Unlock()
	}
	if next, ok := downstream.(*DatagramFlow); ok {
		if next.allowStreamFallback.Load() {
			downstreamLimit = 65507
		} else {
			downstreamLimit = uint16(next.limit.Load())
		}
	}
	f.reportOnce.Do(func() {
		if !f.packet {
			f.reportErr = errProtocol
			return
		}
		f.sendMu.Lock()
		defer f.sendMu.Unlock()
		l := f.link
		l.mu.Lock()
		if f.localFinal || f.aborted || l.closed {
			l.mu.Unlock()
			f.reportErr = net.ErrClosed
			return
		}
		f.packetLimit = min(f.packetLimit, downstreamLimit)
		size := f.packetLimit
		f.packetReady = true
		l.mu.Unlock()
		f.reportErr = l.send(frame{openOK, f.id, binary.BigEndian.AppendUint16(nil, size)})
	})
	return f.reportErr
}

func (l *TCPLink) receiveNativeUDP(f frame) {
	l.mu.Lock()
	defer l.mu.Unlock()
	flow := l.flows[f.id]
	if l.closed || flow == nil || !flow.native || !flow.packetReady || flow.remoteFinal || flow.aborted ||
		len(f.body) > int(flow.packetLimit) || len(flow.packets) >= nativeQueuePackets || flow.nativePacketBytes+len(f.body) > nativeQueueFlowBytes ||
		l.nativeQueued+len(f.body) > nativeQueueLinkBytes {
		return
	}
	flow.preferTCPUntil = time.Time{}
	flow.lastActive.Store(time.Now().UnixNano())
	l.touchActivity()
	flow.packets = append(flow.packets, queuedTCPPacket{body: f.body, viaTCP: false})
	flow.nativePacketBytes += len(f.body)
	flow.packetBytes += len(f.body)
	l.nativeQueued += len(f.body)
	flow.signalPacketLocked()
}

func (l *TCPLink) updateNativeUDPLimit(limit int) {
	if limit <= 0 {
		return
	}
	var ids []uint32
	l.mu.Lock()
	for id, f := range l.flows {
		if f.native {
			f.preferTCPUntil = time.Time{}
			if !f.allowFallback && f.packetReady && int(f.packetLimit) != limit {
				f.packetLimit = uint16(limit)
				ids = append(ids, id)
			}
		}
	}
	l.mu.Unlock()
	for _, id := range ids {
		_ = l.send(frame{datagramLimitFrame, id, binary.BigEndian.AppendUint16(nil, uint16(limit))})
	}
}
