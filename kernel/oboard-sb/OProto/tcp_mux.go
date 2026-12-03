// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/pipe"
)

const (
	dataFrame            = 6
	finFrame             = 8
	maxDataFrame         = 10
	initialFlowCredit    = 256 << 10
	initialLinkCredit    = 8 << 20
	nativeQueuePackets   = 128
	nativeQueueFlowBytes = 128 << 10
	nativeQueueLinkBytes = 1 << 20
)

var errTCPLinkCapacity = errors.New("OProto TCP link capacity exhausted")

type TCPLink struct {
	nativeUDP *nativeUDPLink
	closeUDP  bool
	net.Conn
	sender, receiver                   *recordDirection
	readRecord                         []byte
	receiveScratch, sendScratch        []byte
	writeMu                            sync.Mutex
	mu                                 sync.Mutex
	flows                              map[uint32]*TCPFlow
	closed                             bool
	draining                           bool
	changed                            chan struct{}
	next, last                         uint32
	capacity                           int
	sendLimit, sendBytes               uint64
	recvLimit, recvBytes, recvConsumed uint64
	flowCredit                         uint64
	nativeQueued                       int
	handler                            TCPHandler
	allow                              func(Request) bool
}

type TCPHandler func(context.Context, *TCPFlow, Request)

type TCPFlow struct {
	native                             bool
	responded                          bool
	resultDone                         chan struct{}
	resultOK                           bool
	packet                             bool
	packets                            [][]byte
	packetBytes                        int
	packetWake                         chan struct{}
	target                             packetAddress
	packetLimit                        uint16
	packetReady                        bool
	link                               *TCPLink
	id                                 uint32
	buffer                             bytes.Buffer
	sendMu                             sync.Mutex
	readDeadline, writeDeadline        pipe.Deadline
	sendLimit, sendBytes               uint64
	recvLimit, recvBytes, recvConsumed uint64
	localFinal, remoteFinal, aborted   bool
	openResult                         chan bool
	reportOnce                         sync.Once
	reportErr                          error
}

func tcpSettings(capacity int, native bool) frame {
	f := settingsFrame(uint64(capacity), false)
	binary.BigEndian.PutUint64(f.body[14:22], uint64(capacity))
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
	max, flow, link := uint64(maxFlows), uint64(initialFlowCredit), uint64(initialLinkCredit)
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
			max = v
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
	return int(min(max, maxFlows)), flow, link, udp == 1 && channels > 0, nil
}

func startTCPLink(ctx context.Context, socket net.Conn, k tcpKeys, handler TCPHandler, allow func(Request) bool, hub *NativeUDPHub, expected netip.AddrPort, ownUDP bool) (*TCPLink, error) {
	l := &TCPLink{Conn: socket, sender: k.sender, receiver: k.receiver, readRecord: k.early,
		flows: make(map[uint32]*TCPFlow), changed: make(chan struct{}), next: 1, handler: handler, allow: allow,
		recvLimit: initialLinkCredit}
	if k.earlySent {
		if handler != nil {
			return nil, errProtocol
		}
		f := l.newFlow(1)
		f.sendLimit = 16384
		f.sendBytes = k.earlyBytes
		l.sendBytes = k.earlyBytes
		l.next = 3
	}
	_ = socket.SetDeadline(time.Now().Add(timeout))
	capacity := 0
	if handler != nil {
		capacity = maxFlows
	}
	if handler == nil && !k.earlySent {
		if err := l.send(tcpSettings(capacity, hub != nil)); err != nil {
			return nil, err
		}
	}
	var err error
	var native bool
	l.capacity, l.flowCredit, l.sendLimit, native, err = readTCPSettings(recordReader{l})
	if err != nil {
		return nil, err
	}
	if k.earlySent {
		l.flows[1].sendLimit = l.flowCredit
	}
	if handler != nil {
		if err = l.send(tcpSettings(capacity, hub != nil && native)); err != nil {
			return nil, err
		}
	}
	if native && hub != nil {
		l.nativeUDP = newNativeUDPLink(l, hub, k.udp, expected, handler == nil)
		l.closeUDP = ownUDP
		go l.nativeUDP.run(ctx)
	} else if ownUDP && hub != nil {
		_ = hub.Close()
	}
	_ = socket.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	go func() { defer stop(); defer l.Close(); l.readLoop(ctx) }()
	return l, nil
}

// OpenTCPLink authenticates a native TCP client connection by challenge and FINISH.
func OpenTCPLink(ctx context.Context, socket net.Conn, credential PSKCredential) (*TCPLink, error) {
	return openTCPLink(ctx, socket, credential, nil, netip.AddrPort{})
}
func openTCPLink(ctx context.Context, socket net.Conn, credential PSKCredential, hub *NativeUDPHub, expected netip.AddrPort) (*TCPLink, error) {
	keys, err := clientTCPHandshake(socket, credential)
	if err == nil {
		var l *TCPLink
		l, err = startTCPLink(ctx, socket, keys, nil, nil, hub, expected, hub != nil)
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

type TCPPeer struct {
	Credential PSKCredential
	Target     string
}

// ServeTCPLink serves a single transport connection using explicitly provisioned credentials.
func ServeTCPLink(ctx context.Context, socket net.Conn, peers map[[8]byte]TCPPeer, handler TCPHandler, hubs ...*NativeUDPHub) error {
	return serveTCPLink(ctx, socket, peers, handler, nil, hubs...)
}

func serveTCPLink(ctx context.Context, socket net.Conn, peers map[[8]byte]TCPPeer, handler TCPHandler, authority *ManagedAuthority, hubs ...*NativeUDPHub) error {
	defer socket.Close()
	var hub *NativeUDPHub
	if len(hubs) != 0 {
		hub = hubs[0]
	}
	if handler == nil {
		return errProtocol
	}
	authorize := func(p PSKCredential, r Request) bool {
		return r.Route == p.Route && r.Grant == p.Grant && r.Target == peers[p.Handle].Target
	}
	var accept coldAcceptFunc
	if authority != nil {
		accept = func(p PSKCredential, id coldReplayID, stamp int64, epoch [16]byte, req Request) error {
			if epoch == [16]byte{} || !authorize(p, req) {
				return errProtocol
			}
			return authority.accept(ctx, id, stamp, epoch)
		}
	}
	keys, credential, err := negotiateTCPServer(socket, func(handle [8]byte) (PSKCredential, bool) {
		p, ok := peers[handle]
		return p.Credential, ok
	}, accept)
	if err != nil {
		return err
	}
	if authority != nil && len(keys.early) == 0 {
		if err := authority.verify(ctx, credential.Handle); err != nil {
			return err
		}
	}
	l, err := startTCPLink(ctx, socket, keys, handler, func(r Request) bool {
		return authorize(credential, r)
	}, hub, netip.AddrPort{}, false)
	if err != nil {
		return err
	}
	for {
		l.mu.Lock()
		closed, changed := l.closed, l.changed
		l.mu.Unlock()
		if closed {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			_ = l.Close()
			return ctx.Err()
		}
	}
}

func (l *TCPLink) signalLocked() { close(l.changed); l.changed = make(chan struct{}) }

func (l *TCPLink) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.signalLocked()
	l.mu.Unlock()
	if l.nativeUDP != nil {
		l.nativeUDP.close()
		if l.closeUDP {
			_ = l.nativeUDP.hub.Close()
		}
	}
	return l.Conn.Close()
}

type recordReader struct{ l *TCPLink }

func (l *TCPLink) loadRecord() error {
	if len(l.readRecord) != 0 {
		return nil
	}
	p, err := l.receiver.unsealInto(l.Conn, l.receiveScratch)
	if err == nil {
		l.receiveScratch, l.readRecord = p, p
	}
	return err
}

func (r recordReader) Read(b []byte) (int, error) {
	if err := r.l.loadRecord(); err != nil {
		return 0, err
	}
	n := copy(b, r.l.readRecord)
	r.l.readRecord = r.l.readRecord[n:]
	return n, nil
}

// nextFrame borrows a complete frame until the next record is read. The
// dispatcher consumes it synchronously and copies any retained payload.
func (l *TCPLink) nextFrame() (frame, error) {
	if err := l.loadRecord(); err != nil {
		return frame{}, err
	}
	b := l.readRecord
	if len(b) >= 8 {
		end := 8 + int(binary.BigEndian.Uint16(b[6:8]))
		if end <= len(b) {
			if b[1] != 0 {
				return frame{}, errProtocol
			}
			l.readRecord = b[end:]
			return frame{b[0], binary.BigEndian.Uint32(b[2:6]), b[8:end]}, nil
		}
	}
	return readFrame(recordReader{l})
}

func (l *TCPLink) newFlow(id uint32) *TCPFlow {
	f := &TCPFlow{link: l, id: id, readDeadline: pipe.MakeDeadline(), writeDeadline: pipe.MakeDeadline(), sendLimit: l.flowCredit,
		recvLimit: initialFlowCredit, openResult: make(chan bool, 1), resultDone: make(chan struct{})}
	l.flows[id] = f
	return f
}

func (l *TCPLink) send(f frame) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	return l.sendLocked(f)
}

func (l *TCPLink) sendLocked(f frame) error {
	_ = l.Conn.SetWriteDeadline(time.Now().Add(timeout))
	wire := appendFrame(l.sendScratch[:0], f)
	l.sendScratch = wire
	blocks := (len(wire) + recordMax - 1) / recordMax
	if l.sender.recordCount+uint64(blocks)+1 > recordCountLimit || l.sender.byteCount+uint64(len(wire))+28 > recordByteLimit ||
		time.Since(l.sender.started) >= recordTimeLimit {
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
		wire = wire[size:]
	}
	return nil
}

func nativeOpen(r Request, packet, native bool) ([]byte, error) {
	b, err := openBody(r, 0)
	if err == nil {
		if packet {
			b[16], b[17] = 2, 2
			if native {
				b[17] = 1
			}
		} else {
			b[16], b[17] = 1, 0
		}
	}
	return b, err
}

func parseNativeOpen(b []byte) (Request, []byte, error) {
	if len(b) < 20 || !(b[16] == 1 && b[17] == 0 || b[16] == 2 && (b[17] == 2 || b[17] == 1)) || b[18] == 0 || b[19] != 0 {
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
	return Request{binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:]), b[18], target}, initial, nil
}

func (l *TCPLink) Open(ctx context.Context, r Request) (*TCPFlow, error) {
	return l.openFlow(ctx, r, false, false)
}
func (l *TCPLink) openPacket(ctx context.Context, r Request, native bool) (*TCPFlow, error) {
	f, err := l.openFlow(ctx, r, true, native)
	if err != nil {
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		l.mu.Lock()
		closed, changed := l.closed, l.changed
		l.mu.Unlock()
		if closed {
			_ = f.Close()
			return nil, net.ErrClosed
		}
		select {
		case ok := <-f.openResult:
			if ok {
				return f, nil
			}
			_ = f.Close()
			return nil, errors.New("OProto UoT open rejected")
		case <-wait.Done():
			_ = f.Close()
			return nil, wait.Err()
		case <-changed:
		}
	}
}

func (l *TCPLink) openFlow(ctx context.Context, r Request, packet, native bool) (*TCPFlow, error) {
	body, err := nativeOpen(r, packet, native)
	if err != nil {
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
	flow.packet, flow.native = packet, native
	if native {
		flow.packetWake = make(chan struct{}, 1)
	}
	if packet {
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
	for {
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
			if flow := l.flows[f.id]; flow != nil && flow.native {
				flow.packetLimit = min(flow.packetLimit, binary.BigEndian.Uint16(f.body))
			}
			l.mu.Unlock()
		case rekeyFrame:
			if len(l.readRecord) != 0 || l.receiver.receiveRekey(f) != nil {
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
		case 0x10:
			if f.id != 0 || len(f.body) != 8 || l.send(frame{0x11, 0, f.body}) != nil {
				return
			}
		case 0x11, 0x14:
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

func (l *TCPLink) handleOpen(ctx context.Context, f frame) bool {
	if l.handler == nil || f.id <= l.last || f.id%2 != 1 {
		return false
	}
	l.last = f.id
	r, initial, err := parseNativeOpen(f.body)
	if err != nil {
		return false
	}
	l.mu.Lock()
	// Reserve bounded terminal state even for denied requests; optimistic DATA may already be in flight.
	if len(l.flows) >= maxFlows*2 {
		l.mu.Unlock()
		return false
	}
	admitted := !l.draining && len(l.flows) < maxFlows && l.allow(r)
	flow := l.newFlow(f.id)
	flow.packet = f.body[16] == 2
	flow.native = flow.packet && f.body[17] == 1
	if flow.packet {
		flow.target = packetAddress(r.Target)
		flow.packetLimit = uint16(min(65507, l.flowCredit, l.sendLimit))
	}
	if flow.native {
		flow.packetWake = make(chan struct{}, 1)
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
	l.mu.Unlock()
	if !admitted {
		go func() { _ = flow.HandshakeFailure(errors.New("OProto request denied")); _ = flow.Close() }()
	} else {
		go l.handler(ctx, flow, r)
	}
	return true
}

func (l *TCPLink) handleFlowFrame(f frame) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f.kind == maxDataFrame && f.id == 0 {
		if len(f.body) != 8 {
			return false
		}
		l.sendLimit = max(l.sendLimit, binary.BigEndian.Uint64(f.body))
		l.signalLocked()
		return true
	}
	s := l.flows[f.id]
	if s == nil {
		// A last window update can cross the opposite direction's terminal frame.
		return f.kind == maxDataFrame && len(f.body) == 8 && f.id%2 == 1 && (f.id < l.next || f.id <= l.last)
	}
	switch f.kind {
	case dataFrame, datagramFrame:
		if s.remoteFinal || s.native || s.packet != (f.kind == datagramFrame) || !s.packet && len(f.body) > recordMax-8 ||
			s.packet && (!s.packetReady || len(f.body) > int(s.packetLimit)) || !s.receiveLocked(f.body) {
			return false
		}
		if s.aborted || s.packet {
			if credit := l.renewLinkLocked(); credit != 0 {
				go l.sendCredit(0, credit)
			}
		}
	case maxDataFrame:
		if len(f.body) != 8 {
			return false
		}
		s.sendLimit = max(s.sendLimit, binary.BigEndian.Uint64(f.body))
	case openOK:
		if s.remoteFinal || l.handler != nil || len(f.body) != 2 || s.responded {
			return false
		}
		size := binary.BigEndian.Uint16(f.body)
		if s.packet != (size != 0) || uint64(size) > min(65507, l.flowCredit, l.sendLimit) {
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
			return false
		}
	case openErr, finFrame, resetFrame, closeFrame:
		if f.kind == finFrame && s.packet || f.kind == closeFrame && !s.packet {
			return false
		}
		body := f.body
		if f.kind != finFrame {
			if len(body) != 10 {
				return false
			}
			body = body[2:]
		}
		if len(body) != 8 || binary.BigEndian.Uint64(body) != s.recvBytes || s.remoteFinal {
			return false
		}
		s.remoteFinal = true
		if f.kind != finFrame {
			if f.kind == openErr {
				if l.handler != nil || s.responded || binary.BigEndian.Uint64(body) != 0 {
					return false
				}
				s.responded = true
				close(s.resultDone)
				select {
				case s.openResult <- false:
				default:
				}
			}
			s.discardLocked()
			if credit := l.renewLinkLocked(); credit != 0 {
				go l.sendCredit(0, credit)
			}
			if f.kind == closeFrame {
				go s.finish(closeFrame, 0)
			} else {
				go s.finish(resetFrame, 0xf)
			}
		}
		s.removeIfDoneLocked()
	}
	l.signalLocked()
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
			if len(f.packets) < 32 && f.packetBytes+len(b) <= 64<<10 {
				f.packets = append(f.packets, bytes.Clone(b))
				f.packetBytes += len(b)
			} else {
				l.recvConsumed += size
				f.recvConsumed += size
				if f.recvLimit-f.recvConsumed <= initialFlowCredit/2 {
					f.recvLimit = f.recvConsumed + initialFlowCredit
					go l.sendCredit(f.id, f.recvLimit)
				}
			}
		}
	} else {
		_, _ = f.buffer.Write(b)
	}
	return true
}

func (l *TCPLink) renewLinkLocked() uint64 {
	if l.recvLimit-l.recvConsumed > initialLinkCredit/2 {
		return 0
	}
	l.recvLimit = l.recvConsumed + initialLinkCredit
	return l.recvLimit
}

func (l *TCPLink) sendCredit(id uint32, value uint64) {
	if value > 0 {
		_ = l.send(frame{maxDataFrame, id, binary.BigEndian.AppendUint64(nil, value)})
	}
}

func (f *TCPFlow) IsDatagram() bool { return f.packet }
func (f *TCPFlow) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := f.readPacket(p)
	return n, f.target, err
}
func (f *TCPFlow) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr != nil {
		target, err := CanonicalTarget(addr.String())
		if err != nil || target != string(f.target) {
			return 0, errors.New("OProto UoT cannot change the authorized destination")
		}
	}
	return f.writePacket(p)
}
func (f *TCPFlow) Read(p []byte) (int, error) {
	if f.packet {
		return f.readPacket(p)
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
		if f.buffer.Len() != 0 {
			n, _ := f.buffer.Read(p)
			f.recvConsumed += uint64(n)
			l.recvConsumed += uint64(n)
			var credit uint64
			if !f.remoteFinal && f.recvLimit-f.recvConsumed <= initialFlowCredit/2 {
				f.recvLimit = f.recvConsumed + initialFlowCredit
				credit = f.recvLimit
			}
			linkCredit := l.renewLinkLocked()
			f.removeIfDoneLocked()
			l.mu.Unlock()
			l.sendCredit(f.id, credit)
			l.sendCredit(0, linkCredit)
			return n, nil
		}
		if f.remoteFinal {
			l.mu.Unlock()
			return 0, io.EOF
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-f.readDeadline.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// A chained receiver can start forwarding the upload while its downstream
// OPEN is pending. Its response direction begins with OPEN_OK.
func (f *TCPFlow) waitOpenReply() error {
	l := f.link
	if l.handler == nil {
		return nil
	}
	for {
		l.mu.Lock()
		ready, closed, changed := f.responded, f.aborted || f.localFinal || l.closed, l.changed
		l.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		if ready {
			return nil
		}
		select {
		case <-changed:
		case <-f.writeDeadline.Wait():
			return os.ErrDeadlineExceeded
		}
	}
}

func (f *TCPFlow) Write(p []byte) (int, error) {
	if f.packet {
		return f.writePacket(p)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := f.waitOpenReply(); err != nil {
		return 0, err
	}
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	l := f.link
	var total int
	for len(p) > 0 {
		select {
		case <-f.writeDeadline.Wait():
			return total, os.ErrDeadlineExceeded
		default:
		}
		l.mu.Lock()
		if f.localFinal || f.aborted || l.closed {
			l.mu.Unlock()
			return total, net.ErrClosed
		}
		n := int(min(uint64(len(p)), recordMax-8, f.sendLimit-f.sendBytes, l.sendLimit-l.sendBytes))
		if n != 0 {
			f.sendBytes += uint64(n)
			l.sendBytes += uint64(n)
			l.mu.Unlock()
			if err := l.send(frame{dataFrame, f.id, p[:n]}); err != nil {
				return total, err
			}
			total += n
			p = p[n:]
			continue
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-f.writeDeadline.Wait():
			return total, os.ErrDeadlineExceeded
		}
	}
	return total, nil
}

func (f *TCPFlow) removeIfDoneLocked() {
	if f.localFinal && f.remoteFinal && f.buffer.Len() == 0 && len(f.packets) == 0 {
		delete(f.link.flows, f.id)
	}
}

func (f *TCPFlow) discardLocked() {
	f.aborted = true
	if f.native {
		f.link.nativeQueued -= f.packetBytes
	} else {
		f.link.recvConsumed += uint64(f.buffer.Len() + f.packetBytes)
	}
	f.packets = nil
	f.packetBytes = 0
	f.buffer = bytes.Buffer{}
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
	l.signalLocked()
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
	l.signalLocked()
	l.mu.Unlock()
	l.sendCredit(0, credit)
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
			select {
			case <-next.resultDone:
				if next.resultOK {
					_ = f.ConnHandshakeSuccess(nil)
					return
				}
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
			l.signalLocked()
			l.mu.Unlock()
		}
	})
	return f.reportErr
}

func (f *TCPFlow) HandshakeFailure(error) error {
	f.reportOnce.Do(func() { f.reportErr = f.finish(openErr, 7) })
	return f.reportErr
}

func (f *TCPFlow) readPacket(p []byte) (int, error) {
	if !f.packet {
		return 0, errProtocol
	}
	l := f.link
	for {
		l.mu.Lock()
		if f.aborted || l.closed {
			l.mu.Unlock()
			return 0, net.ErrClosed
		}
		if len(f.packets) > 0 {
			b := f.packets[0]
			f.packets[0] = nil
			f.packets = f.packets[1:]
			f.packetBytes -= len(b)
			if f.native {
				l.nativeQueued -= len(b)
				if len(f.packets) != 0 {
					f.signalPacketLocked()
				}
				f.removeIfDoneLocked()
				l.mu.Unlock()
				if len(b) > len(p) {
					return 0, io.ErrShortBuffer
				}
				return copy(p, b), nil
			}
			f.recvConsumed += uint64(len(b))
			l.recvConsumed += uint64(len(b))
			var credit uint64
			if !f.remoteFinal && f.recvLimit-f.recvConsumed <= initialFlowCredit/2 {
				f.recvLimit = f.recvConsumed + initialFlowCredit
				credit = f.recvLimit
			}
			linkCredit := l.renewLinkLocked()
			f.removeIfDoneLocked()
			l.mu.Unlock()
			l.sendCredit(f.id, credit)
			l.sendCredit(0, linkCredit)
			if len(b) > len(p) {
				return 0, io.ErrShortBuffer
			}
			return copy(p, b), nil
		}
		if f.remoteFinal {
			l.mu.Unlock()
			return 0, io.EOF
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-f.packetWake:
		case <-f.readDeadline.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (f *TCPFlow) writePacket(p []byte) (int, error) {
	if !f.packet {
		return 0, errProtocol
	}
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	l := f.link
	for {
		l.mu.Lock()
		if l.closed || f.aborted || f.localFinal || !f.packetReady {
			l.mu.Unlock()
			return 0, net.ErrClosed
		}
		size := uint64(len(p))
		if size > uint64(f.packetLimit) {
			l.mu.Unlock()
			return 0, errors.New("OProto UoT packet exceeds negotiated size")
		}
		if f.native {
			l.mu.Unlock()
			if err := l.nativeUDP.send(frame{datagramFrame, f.id, p}); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		if size <= min(f.sendLimit-f.sendBytes, l.sendLimit-l.sendBytes) {
			f.sendBytes += size
			l.sendBytes += size
			l.mu.Unlock()
			if err := l.send(frame{datagramFrame, f.id, p}); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-f.writeDeadline.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (f *TCPFlow) PacketConnHandshakeSuccess(downstream net.PacketConn) error {
	downstreamLimit := uint16(65507)
	if next, ok := downstream.(*TCPFlow); ok && next.packet {
		next.link.mu.Lock()
		downstreamLimit = next.packetLimit
		next.link.mu.Unlock()
	}
	if next, ok := downstream.(*DatagramFlow); ok {
		downstreamLimit = uint16(next.limit.Load())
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

func (f *TCPFlow) signalPacketLocked() {
	select {
	case f.packetWake <- struct{}{}:
	default:
	}
}

func (l *TCPLink) receiveNativeUDP(f frame) {
	l.mu.Lock()
	defer l.mu.Unlock()
	flow := l.flows[f.id]
	if l.closed || flow == nil || !flow.native || !flow.packetReady || flow.remoteFinal || flow.aborted ||
		len(f.body) > int(flow.packetLimit) || len(flow.packets) >= nativeQueuePackets || flow.packetBytes+len(f.body) > nativeQueueFlowBytes ||
		l.nativeQueued+len(f.body) > nativeQueueLinkBytes {
		return
	}
	flow.packets = append(flow.packets, f.body)
	flow.packetBytes += len(f.body)
	l.nativeQueued += len(f.body)
	flow.signalPacketLocked()
}

func (l *TCPLink) reduceNativeUDPLimit(limit int) {
	if limit <= 0 {
		return
	}
	var ids []uint32
	l.mu.Lock()
	for id, f := range l.flows {
		if f.native && f.packetReady && int(f.packetLimit) > limit {
			f.packetLimit = uint16(limit)
			ids = append(ids, id)
		}
	}
	l.mu.Unlock()
	for _, id := range ids {
		_ = l.send(frame{datagramLimitFrame, id, binary.BigEndian.AppendUint16(nil, uint16(limit))})
	}
}
