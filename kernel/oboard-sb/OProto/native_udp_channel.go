// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	udpChannelFrame = 0x0c
	udpOffer        = 1
	udpAck          = 2
	udpClose        = 3
	udpReady        = 4
	udpBase         = 1232
	udpMaximum      = 1400
)

var errNativeUDPUnavailable = errors.New("OProto native UDP path is unavailable")

// NativeUDPHub demultiplexes only IDs previously installed on authenticated TCP links.
type NativeUDPHub struct {
	socket   net.PacketConn
	mu       sync.RWMutex
	channels map[uint64]*udpGeneration
}

func NewNativeUDPHub(socket net.PacketConn) *NativeUDPHub {
	h := &NativeUDPHub{socket: socket, channels: make(map[uint64]*udpGeneration)}
	go h.read()
	return h
}

func (h *NativeUDPHub) Close() error { return h.socket.Close() }

type udpAddrPortSocket interface {
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
}

func (h *NativeUDPHub) read() {
	read := func(p []byte) (int, netip.AddrPort, error) {
		n, addr, err := h.socket.ReadFrom(p)
		if err != nil {
			return n, netip.AddrPort{}, err
		}
		if udp, ok := addr.(*net.UDPAddr); ok {
			return n, udp.AddrPort(), nil
		}
		source, _ := netip.ParseAddrPort(addr.String())
		return n, source, nil
	}
	if socket, ok := h.socket.(udpAddrPortSocket); ok {
		read = socket.ReadFromUDPAddrPort
	}
	buffer := make([]byte, udpMaximum+1)
	for {
		n, source, err := read(buffer)
		if err != nil {
			return
		}
		if n < nativeUDPOverhead || n > udpMaximum || !source.IsValid() {
			continue
		}
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		h.mu.RLock()
		g := h.channels[binary.BigEndian.Uint64(buffer)]
		h.mu.RUnlock()
		if g != nil {
			g.receive(buffer[:n], source)
		}
	}
}

func (h *NativeUDPHub) write(p []byte, addr netip.AddrPort) (int, error) {
	if socket, ok := h.socket.(udpAddrPortSocket); ok {
		return socket.WriteToUDPAddrPort(p, addr)
	}
	return h.socket.WriteTo(p, net.UDPAddrFromAddrPort(addr))
}

func (h *NativeUDPHub) install(g *udpGeneration) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.channels[g.local.id] != nil {
		return errProtocol
	}
	h.channels[g.local.id] = g
	return nil
}

func (h *NativeUDPHub) remove(g *udpGeneration) {
	h.mu.Lock()
	if h.channels[g.local.id] == g {
		delete(h.channels, g.local.id)
	}
	h.mu.Unlock()
}

type udpChannelOffer struct {
	ref  uint32
	id   uint64
	salt [16]byte
	size uint16
}

func makeUDPOffer(ref uint32) (udpChannelOffer, error) {
	var random [24]byte
	if _, err := rand.Read(random[:]); err != nil {
		return udpChannelOffer{}, err
	}
	id := binary.BigEndian.Uint64(random[:8])
	if id == 0 {
		return udpChannelOffer{}, errProtocol
	}
	return udpChannelOffer{ref, id, [16]byte(random[8:]), udpMaximum}, nil
}

func (o udpChannelOffer) body(op byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{op}, o.ref)
	b = binary.BigEndian.AppendUint64(b, o.id)
	b = append(b, o.salt[:]...)
	return binary.BigEndian.AppendUint16(b, o.size)
}

func parseUDPOffer(b []byte) (udpChannelOffer, error) {
	if len(b) != 31 {
		return udpChannelOffer{}, errProtocol
	}
	o := udpChannelOffer{binary.BigEndian.Uint32(b[1:]), binary.BigEndian.Uint64(b[5:]), [16]byte(b[13:29]), binary.BigEndian.Uint16(b[29:])}
	if o.id == 0 || o.ref == 0 || o.size < 56 || o.size > udpMaximum {
		return udpChannelOffer{}, errProtocol
	}
	return o, nil
}

type nativeUDPLink struct {
	link                 *TCPLink
	hub                  *NativeUDPHub
	root                 [32]byte
	client               bool
	expected             netip.AddrPort
	mu                   sync.Mutex
	pending, active, old *udpGeneration
	ref                  uint32
	wait                 chan struct{}
	wake                 chan struct{}
	closed               bool
}

type udpGeneration struct {
	raiseAfter            time.Time
	owner                 *nativeUDPLink
	local, remote         udpChannelOffer
	tx, rx                *nativeUDPPacketKey
	created               time.Time
	retire                time.Time
	addr                  netip.AddrPort
	candidate             netip.AddrPort
	budget                int
	pathVerified          bool
	localSize, remoteSize int
	probeToken            [16]byte
	probeSize             int
	probePassed           int
	probeCount            int
	probeAt               time.Time
	probeFrom             netip.AddrPort
}

func newNativeUDPLink(l *TCPLink, hub *NativeUDPHub, root [32]byte, expected netip.AddrPort, client bool) *nativeUDPLink {
	return &nativeUDPLink{link: l, hub: hub, root: root, client: client, expected: expected, wait: make(chan struct{}), wake: make(chan struct{}, 1)}
}

func (u *nativeUDPLink) signalLocked() { close(u.wait); u.wait = make(chan struct{}) }

func (u *nativeUDPLink) schedule() {
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

func (u *nativeUDPLink) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return
	}
	u.closed = true
	for _, g := range []*udpGeneration{u.pending, u.active, u.old} {
		if g != nil {
			u.hub.remove(g)
		}
	}
	u.signalLocked()
	u.schedule()
}

func (g *udpGeneration) installLocked(remote udpChannelOffer) error {
	g.remote = remote
	client, server := g.local.salt, remote.salt
	localRole := byte(0)
	if !g.owner.client {
		client, server = remote.salt, g.local.salt
		localRole = 1
	}
	g.tx = newNativeUDPPacketKey(g.owner.root, nativeUDPParameters{g.local.ref, remote.id, client, server, localRole, int(remote.size)})
	g.rx = newNativeUDPPacketKey(g.owner.root, nativeUDPParameters{g.local.ref, g.local.id, client, server, 1 - localRole, int(g.local.size)})
	return g.owner.hub.install(g)
}

func (u *nativeUDPLink) control(f frame) bool {
	if f.id != 0 || len(f.body) < 5 {
		return false
	}
	op := f.body[0]
	ref := binary.BigEndian.Uint32(f.body[1:])
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return false
	}
	var reply []byte
	switch op {
	case udpOffer, udpAck:
		remote, err := parseUDPOffer(f.body)
		if err != nil {
			u.mu.Unlock()
			return false
		}
		if op == udpOffer {
			if u.client || ref <= u.ref || u.pending != nil {
				u.mu.Unlock()
				return false
			}
			local, err := makeUDPOffer(ref)
			if err != nil {
				u.mu.Unlock()
				return false
			}
			g := &udpGeneration{owner: u, local: local, created: time.Now()}
			if u.active != nil && u.active.pathVerified {
				g.addr, g.candidate, g.pathVerified = u.active.addr, u.active.addr, true
			}
			if g.installLocked(remote) != nil {
				u.mu.Unlock()
				return false
			}
			u.ref, u.pending = ref, g
			reply = local.body(udpAck)
		} else {
			if u.client && ref <= u.ref && u.generationLocked(ref) == nil {
				u.mu.Unlock()
				return true
			}
			if !u.client || u.pending == nil || u.pending.local.ref != ref || u.pending.rx != nil {
				u.mu.Unlock()
				return false
			}
			if u.pending.installLocked(remote) != nil {
				u.mu.Unlock()
				return false
			}
		}
	case udpReady:
		if len(f.body) != 7 {
			u.mu.Unlock()
			return false
		}
		size := int(binary.BigEndian.Uint16(f.body[5:]))
		g := u.generationLocked(ref)
		if g == nil && ref <= u.ref {
			u.mu.Unlock()
			return true
		}
		if g == nil || size != 0 && size < udpBase || size > int(g.local.size) {
			u.mu.Unlock()
			return false
		}
		g.remoteSize = size
		u.promoteLocked(g)
		u.signalLocked()
	case udpClose:
		if len(f.body) != 7 {
			u.mu.Unlock()
			return false
		}
		if g := u.generationLocked(ref); g != nil {
			u.removeLocked(g)
		}
	default:
		u.mu.Unlock()
		return false
	}
	limit := u.limitLocked()
	u.mu.Unlock()
	if op == udpReady && limit > 0 {
		u.link.reduceNativeUDPLimit(limit)
	}
	if reply != nil && u.link.send(frame{udpChannelFrame, 0, reply}) != nil {
		return false
	}
	u.schedule()
	return true
}

func (u *nativeUDPLink) generationLocked(ref uint32) *udpGeneration {
	for _, g := range []*udpGeneration{u.pending, u.active, u.old} {
		if g != nil && g.local.ref == ref {
			return g
		}
	}
	return nil
}

func (u *nativeUDPLink) removeLocked(g *udpGeneration) {
	u.hub.remove(g)
	switch g {
	case u.pending:
		u.pending = nil
	case u.active:
		u.active = nil
	case u.old:
		u.old = nil
	}
	u.signalLocked()
}

func (u *nativeUDPLink) promoteLocked(g *udpGeneration) {
	if g != u.pending || !g.pathVerified || g.localSize < udpBase || g.remoteSize < udpBase {
		return
	}
	if u.old != nil {
		u.removeLocked(u.old)
	}
	if u.active != nil {
		u.old = u.active
		u.old.retire = time.Now().Add(30 * time.Second)
	}
	u.active, u.pending = g, nil
	u.signalLocked()
}

func (g *udpGeneration) receive(packet []byte, source netip.AddrPort) {
	if g.owner.client && source != g.owner.expected {
		return
	}
	f, err := g.rx.open(packet)
	if err != nil {
		return
	}
	u := g.owner
	u.mu.Lock()
	if u.closed || u.generationLocked(g.local.ref) != g {
		u.mu.Unlock()
		return
	}
	var deliver, progress bool
	switch f.kind {
	case nativeUDPChallenge:
		// A candidate cannot replace the return address until it answers our challenge.
		if source != g.addr {
			if g.candidate.IsValid() && source != g.candidate && time.Since(g.probeAt) < 3*time.Second {
				break
			}
			if g.candidate != source {
				g.candidate = source
				g.budget = 0
				g.probeSize = 0
				g.probeCount = 0
				g.probePassed = 0
			}
			g.budget = min(3*udpMaximum, g.budget+len(packet))
		}
		progress = !g.pathVerified || source != g.addr
		if source == g.addr && g.pathVerified || g.budget >= 56 {
			if source != g.addr || !g.pathVerified {
				g.budget -= 56
			}
			_ = g.sendLocked(frame{nativeUDPResponse, 0, f.body[:16]}, source, 0)
		}
	case nativeUDPResponse:
		if source == g.probeFrom && g.probeSize != 0 && [16]byte(f.body) == g.probeToken && time.Since(g.probeAt) <= 3*time.Second {
			progress = true
			g.probePassed = g.probeSize
			g.probeSize, g.probeCount = 0, 0
			if !g.pathVerified || source != g.addr {
				g.addr, g.pathVerified = source, true
				g.localSize = 0
			}
		}
	case datagramFrame:
		deliver = (g == u.active || g == u.old && time.Now().Before(g.retire)) && g.pathVerified && source == g.addr && len(packet) <= g.remoteSize
	}
	u.mu.Unlock()
	if progress {
		u.schedule()
	}
	if deliver {
		u.link.receiveNativeUDP(f)
	}
}

func (g *udpGeneration) sendLocked(f frame, addr netip.AddrPort, padBytes int) error {
	wireLen, err := g.tx.sealAndWrite(f, padBytes, func(wire []byte) (int, error) {
		return g.owner.hub.write(wire, addr)
	})
	if err == nil && f.kind == datagramFrame && g.owner.link != nil && g.owner.link.shaper != nil {
		g.owner.link.shaper.recordSend(len(f.body), wireLen, padBytes)
	}
	return err
}

func (u *nativeUDPLink) limitLocked() int {
	g := u.active
	if g == nil || !g.pathVerified || g.localSize < udpBase || g.remoteSize < udpBase {
		return 0
	}
	return min(g.localSize, g.remoteSize) - nativeUDPOverhead
}

func (u *nativeUDPLink) limit() int { u.mu.Lock(); defer u.mu.Unlock(); return u.limitLocked() }

func (u *nativeUDPLink) send(f frame) error {
	u.mu.Lock()
	limit := u.limitLocked()
	if u.closed || limit == 0 || len(f.body) > limit {
		u.mu.Unlock()
		return errNativeUDPUnavailable
	}
	g := u.active
	addr := g.addr
	maxPlain := min(g.localSize, g.remoteSize) - 32
	u.mu.Unlock()

	var padBytes int
	if shaper := u.link.shaper; shaper != nil && shaper.paddingEnabled() {
		shaper.udpMu.Lock()
		padBytes = shaper.choosePaddingBytesLocked(8+len(f.body), maxPlain)
		shaper.udpMu.Unlock()
	}
	return g.sendLocked(f, addr, padBytes)
}

func (u *nativeUDPLink) await(ctx context.Context) error {
	for {
		u.mu.Lock()
		limit, closed, wait := u.limitLocked(), u.closed, u.wait
		u.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		if limit > 0 {
			return nil
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (u *nativeUDPLink) run(ctx context.Context) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	u.schedule()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-u.wake:
		}
		now := time.Now()
		var controls [][]byte
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			return
		}
		if u.old != nil && !now.Before(u.old.retire) {
			u.removeLocked(u.old)
		}
		if u.pending != nil && now.Sub(u.pending.created) > 25*time.Second {
			ref := u.pending.local.ref
			u.removeLocked(u.pending)
			controls = append(controls, binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint32([]byte{udpClose}, ref), 9))
		}
		if u.client && u.pending == nil && (u.active == nil || u.active.rotateSoon(now)) && u.ref < ^uint32(0) {
			local, err := makeUDPOffer(u.ref + 1)
			if err == nil {
				g := &udpGeneration{owner: u, local: local, created: now, candidate: u.expected}
				if u.active != nil && u.active.pathVerified {
					g.addr, g.pathVerified = u.active.addr, true
				}
				u.pending, u.ref = g, local.ref
				controls = append(controls, local.body(udpOffer))
			}
		}
		for _, g := range []*udpGeneration{u.pending, u.active} {
			if g == nil || g.tx == nil {
				continue
			}
			if size, changed := g.tickLocked(now); changed {
				controls = append(controls, binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint32([]byte{udpReady}, g.local.ref), uint16(size)))
				u.promoteLocked(g)
			}
		}
		limit := u.limitLocked()
		u.mu.Unlock()
		if limit > 0 {
			u.link.reduceNativeUDPLimit(limit)
		}
		for _, body := range controls {
			if u.link.send(frame{udpChannelFrame, 0, body}) != nil {
				return
			}
		}
	}
}

func (g *udpGeneration) rotateSoon(now time.Time) bool {
	if now.Sub(g.created) >= 25*time.Minute {
		return true
	}
	for _, k := range []*nativeUDPPacketKey{g.tx, g.rx} {
		k.mu.Lock()
		due := k.records >= recordCountLimit*3/4 || k.bytes >= recordByteLimit*3/4
		k.mu.Unlock()
		if due {
			return true
		}
	}
	return false
}

func (g *udpGeneration) tickLocked(now time.Time) (int, bool) {
	addr := g.candidate
	if !addr.IsValid() {
		return 0, false
	}
	if g.probeSize != 0 && now.Sub(g.probeAt) < 3*time.Second {
		return 0, false
	}
	if g.probeCount >= 3 {
		size := g.probeSize
		g.probeSize, g.probeCount = 0, 0
		if size == udpBase && g.localSize != 0 {
			g.localSize = 0
			g.probePassed = 0
			return 0, true
		}
		if size > udpBase && g.localSize > udpBase {
			g.localSize = udpBase
			g.probePassed = 0
			return g.localSize, true
		}
		if g.localSize >= udpBase {
			g.probeAt = now
			g.raiseAfter = now.Add(30 * time.Second)
			return g.localSize, false
		}
		g.probePassed = 0
	}
	size := g.probeSize
	if size == 0 {
		switch {
		case !g.pathVerified || g.addr != addr:
			size = 56
		case g.probePassed < udpBase:
			size = udpBase
		case g.localSize < g.probePassed:
			g.localSize = g.probePassed
			return g.localSize, true
		case g.localSize < int(g.remote.size) && !now.Before(g.raiseAfter) && now.Sub(g.probeAt) >= time.Second:
			size = int(g.remote.size)
			if g.localSize < 1240 {
				size = min(size, 1240)
			}
		case now.Sub(g.probeAt) >= 15*time.Second:
			size = g.localSize
		default:
			return 0, false
		}
	}
	if size > int(g.remote.size) {
		return 0, false
	}
	needsBudget := !(g.owner.client && addr == g.owner.expected) && (!g.pathVerified || addr != g.addr)
	if needsBudget && g.budget < size {
		return 0, false
	}
	if _, err := rand.Read(g.probeToken[:]); err != nil {
		return 0, false
	}
	probe, err := nativeUDPProbe(g.probeToken, size)
	if err != nil {
		return 0, false
	}
	if needsBudget {
		g.budget -= size
	}
	g.probeSize, g.probeFrom, g.probeAt = size, addr, now
	g.probeCount++
	if g.sendLocked(probe, addr, 0) != nil {
		return 0, false
	}
	return 0, false
}
