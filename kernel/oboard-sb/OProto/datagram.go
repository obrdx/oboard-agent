// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/pipe"
)

const (
	datagramFrame             = 7
	resetFrame                = 9
	closeFrame                = 11
	datagramLimitFrame        = 0x15
	maxDatagramFlows          = 256
	quicDatagramPayload       = 1350 // Supports 1200-byte RFC 9000 QUIC Initial packets via PMTUD
	quicDatagramMaxWire       = 1500
	quicDatagramFallbackMax   = 65507
	quicDatagramFallbackMagic = byte(datagramFrame)
)

type DatagramHandler func(context.Context, *DatagramFlow, Request)

type packetAddress string

func (a packetAddress) Network() string { return "udp" }
func (a packetAddress) String() string  { return string(a) }

type queuedDatagram struct {
	body   []byte
	queued time.Time
}

type DatagramFlow struct {
	conn                        *quic.Conn
	id                          uint32
	target                      packetAddress
	packetAddr                  bool
	packetAllow                 func(string) bool
	quicMode                    string
	receive                     chan queuedDatagram
	done                        chan struct{}
	openResult                  chan error
	readDeadline, writeDeadline pipe.Deadline
	lastActive                  atomic.Int64
	limit                       atomic.Uint32
	allowStreamFallback         atomic.Bool
	ready                       atomic.Bool
	closeOnce, reportOnce       sync.Once
	reportErr                   error
	send                        func(frame) error
	sendFallback                func(frame) error
	remove                      func()
	server                      bool
}

func newDatagramFlow(conn *quic.Conn, id uint32, target string, packetAddr bool, packetAllow func(string) bool, send, sendFallback func(frame) error, allowFallback bool, remove func(), server bool) *DatagramFlow {
	f := &DatagramFlow{
		conn: conn, id: id, target: packetAddress(target), packetAddr: packetAddr, packetAllow: packetAllow,
		receive: make(chan queuedDatagram, 64), done: make(chan struct{}),
		openResult: make(chan error, 1), readDeadline: pipe.MakeDeadline(), writeDeadline: pipe.MakeDeadline(),
		send: send, sendFallback: sendFallback, remove: remove, server: server,
	}
	f.allowStreamFallback.Store(allowFallback)
	f.lastActive.Store(time.Now().UnixNano())
	f.limit.Store(quicDatagramPayload)
	return f
}

func (f *DatagramFlow) HasPacketAddr() bool { return f.packetAddr }

func (f *DatagramFlow) SetQuicMode(mode string) { f.quicMode = mode }

func (f *DatagramFlow) updateLimit(limit uint32) {
	for old := f.limit.Load(); limit < old; old = f.limit.Load() {
		if f.limit.CompareAndSwap(old, limit) {
			return
		}
	}
}

func (f *DatagramFlow) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case <-f.done:
			return 0, nil, net.ErrClosed
		case <-f.conn.Context().Done():
			return 0, nil, net.ErrClosed
		case <-f.readDeadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		case packet := <-f.receive:
			if time.Since(packet.queued) > 250*time.Millisecond {
				continue
			}
			if !f.allowStreamFallback.Load() && len(packet.body) > int(f.limit.Load()) {
				continue
			}
			if f.packetAddr {
				addr, canonical, payload, err := decodePacketBody(packet.body, f.packetAllow != nil)
				if err != nil {
					continue
				}
				if f.packetAllow != nil && !f.packetAllow(canonical) {
					continue
				}
				if len(p) < len(payload) {
					return 0, nil, io.ErrShortBuffer
				}
				return copy(p, payload), addr, nil
			}
			if len(p) < len(packet.body) {
				return 0, nil, io.ErrShortBuffer
			}
			return copy(p, packet.body), f.target, nil
		}
	}
}

func (f *DatagramFlow) WriteTo(p []byte, addr net.Addr) (int, error) {
	wire := p
	if f.packetAddr {
		if !f.server && f.quicMode == QuicModeReject && isAddrPort443(addr, f.target) {
			return len(p), nil
		}
		var err error
		wire, err = encodePacketBody(addr, f.target, p)
		if err != nil {
			return 0, err
		}
	} else if addr != nil {
		target, err := CanonicalTarget(addr.String())
		if err != nil || target != string(f.target) {
			return 0, errors.New("OProto datagram destination differs from authorized flow")
		}
	}
	select {
	case <-f.done:
		return 0, net.ErrClosed
	case <-f.conn.Context().Done():
		return 0, net.ErrClosed
	case <-f.writeDeadline.Wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	if !f.ready.Load() {
		return 0, errors.New("OProto datagram flow is not ready")
	}
	if len(wire) > quicDatagramFallbackMax {
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: quicDatagramFallbackMax}
	}
	limit := int(f.limit.Load())
	if len(wire) > limit {
		if f.allowStreamFallback.Load() && f.sendFallback != nil {
			if err := f.sendFallback(frame{datagramFrame, f.id, wire}); err != nil {
				return 0, err
			}
			f.lastActive.Store(time.Now().UnixNano())
			return len(p), nil
		}
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(limit)}
	}
	b := make([]byte, 8+len(wire))
	b[0] = datagramFrame
	binary.BigEndian.PutUint32(b[2:], f.id)
	binary.BigEndian.PutUint16(b[6:], uint16(len(wire)))
	copy(b[8:], wire)
	if err := f.conn.SendDatagram(b); err != nil {
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) {
			if tooLarge.MaxDatagramPayloadSize > 8 {
				f.updateLimit(uint32(tooLarge.MaxDatagramPayloadSize - 8))
				_ = f.send(frame{datagramLimitFrame, f.id, binary.BigEndian.AppendUint16(nil, uint16(f.limit.Load()))})
			}
			// Seamlessly carry oversized packets (such as 1200-byte inner QUIC Initials before PMTUD)
			// over the dedicated unidirectional fallback stream without blocking control frames.
			if f.allowStreamFallback.Load() && f.sendFallback != nil {
				if fbErr := f.sendFallback(frame{datagramFrame, f.id, wire}); fbErr != nil {
					return 0, fbErr
				}
				f.lastActive.Store(time.Now().UnixNano())
				return len(p), nil
			}
		}
		return 0, err
	}
	f.lastActive.Store(time.Now().UnixNano())
	return len(p), nil
}

// ReadPackets drains up to max queued datagrams into buffers allocated by alloc.
// Blocks for the first valid datagram and greedily collects any additional already-queued packets.
func (f *DatagramFlow) ReadPackets(max int, alloc func(int) *buf.Buffer) ([]*buf.Buffer, []net.Addr, error) {
	if max <= 0 {
		max = 1
	}
	decodeOne := func(packet queuedDatagram) (*buf.Buffer, net.Addr, bool) {
		if time.Since(packet.queued) > 250*time.Millisecond {
			return nil, nil, false
		}
		if !f.allowStreamFallback.Load() && len(packet.body) > int(f.limit.Load()) {
			return nil, nil, false
		}
		var addr net.Addr = f.target
		payload := packet.body
		if f.packetAddr {
			decodedAddr, canonical, decodedPayload, err := decodePacketBody(packet.body, f.packetAllow != nil)
			if err != nil {
				return nil, nil, false
			}
			if f.packetAllow != nil && !f.packetAllow(canonical) {
				return nil, nil, false
			}
			addr = decodedAddr
			payload = decodedPayload
		}
		b := alloc(len(payload))
		_, _ = b.Write(payload)
		return b, addr, true
	}

	var bufs []*buf.Buffer
	var addrs []net.Addr
	for len(bufs) == 0 {
		select {
		case <-f.done:
			return nil, nil, net.ErrClosed
		case <-f.conn.Context().Done():
			return nil, nil, net.ErrClosed
		case <-f.readDeadline.Wait():
			return nil, nil, os.ErrDeadlineExceeded
		case packet := <-f.receive:
			if b, addr, ok := decodeOne(packet); ok {
				bufs = append(bufs, b)
				addrs = append(addrs, addr)
			}
		}
	}
	for len(bufs) < max {
		select {
		case packet := <-f.receive:
			if b, addr, ok := decodeOne(packet); ok {
				bufs = append(bufs, b)
				addrs = append(addrs, addr)
			}
		default:
			return bufs, addrs, nil
		}
	}
	return bufs, addrs, nil
}

func (f *DatagramFlow) finish(reply bool) error {
	var err error
	f.closeOnce.Do(func() {
		close(f.done)
		f.remove()
		f.readDeadline.Set(time.Time{})
		f.writeDeadline.Set(time.Time{})
		if reply && f.conn.Context().Err() == nil {
			err = f.send(frame{closeFrame, f.id, make([]byte, 10)})
		}
	})
	return err
}

func (f *DatagramFlow) Close() error        { return f.finish(true) }
func (f *DatagramFlow) LocalAddr() net.Addr { return f.conn.LocalAddr() }
func (f *DatagramFlow) RemoteAddr() net.Addr { return f.target }
func (f *DatagramFlow) PeerAddr() net.Addr {
	if f.conn != nil {
		return f.conn.RemoteAddr()
	}
	return nil
}
func (f *DatagramFlow) Read(p []byte) (int, error)         { n, _, err := f.ReadFrom(p); return n, err }
func (f *DatagramFlow) Write(p []byte) (int, error)        { return f.WriteTo(p, nil) }
func (f *DatagramFlow) SetReadDeadline(t time.Time) error  { f.readDeadline.Set(t); return nil }
func (f *DatagramFlow) SetWriteDeadline(t time.Time) error { f.writeDeadline.Set(t); return nil }
func (f *DatagramFlow) SetDeadline(t time.Time) error {
	f.readDeadline.Set(t)
	f.writeDeadline.Set(t)
	return nil
}

func (f *DatagramFlow) PacketConnHandshakeSuccess(downstream net.PacketConn) error {
	if !f.server {
		return nil
	}
	downstream = unwrapPacketConn(downstream)
	if next, ok := downstream.(*DatagramFlow); ok {
		f.updateLimit(next.limit.Load())
	}
	if next, ok := downstream.(*TCPFlow); ok && next.packet {
		next.link.mu.Lock()
		nextLimit := uint32(next.packetLimit)
		strict := next.native && !next.allowFallback
		next.link.mu.Unlock()
		if strict && nextLimit > 0 {
			f.updateLimit(nextLimit)
			f.allowStreamFallback.Store(false)
		}
	}
	f.reportOnce.Do(func() {
		f.ready.Store(true)
		f.reportErr = f.send(frame{openOK, f.id, binary.BigEndian.AppendUint16(nil, uint16(f.limit.Load()))})
		if f.reportErr != nil {
			f.ready.Store(false)
		}
	})
	return f.reportErr
}

func (f *DatagramFlow) HandshakeFailure(err error) error {
	if !f.server {
		return nil
	}
	code := openErrGeneric
	if isUDPUnsupportedError(err) {
		code = openErrUDPUnsupported
	}
	f.reportOnce.Do(func() {
		f.reportErr = f.send(frame{openErr, f.id, binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint16(nil, code), 0)})
		_ = f.finish(false)
	})
	return f.reportErr
}

type datagramSet struct {
	mu            sync.Mutex
	flows         map[uint32]*DatagramFlow
	allowFallback bool
	fallbackMu    sync.Mutex
	fallbackConn  *quic.Conn
	fallbackTx    *quic.SendStream
}

func (d *datagramSet) sendFallbackFrame(conn *quic.Conn, f frame) error {
	d.fallbackMu.Lock()
	defer d.fallbackMu.Unlock()
	if d.fallbackTx == nil || d.fallbackConn != conn {
		stream, err := conn.OpenUniStream()
		if err != nil {
			return err
		}
		_ = stream.SetWriteDeadline(time.Now().Add(timeout))
		if err := writeAll(stream, []byte{quicDatagramFallbackMagic}); err != nil {
			stream.CancelWrite(1)
			return err
		}
		_ = stream.SetWriteDeadline(time.Time{})
		d.fallbackConn = conn
		d.fallbackTx = stream
	}
	_ = d.fallbackTx.SetWriteDeadline(time.Now().Add(timeout))
	err := writeFrame(d.fallbackTx, f)
	_ = d.fallbackTx.SetWriteDeadline(time.Time{})
	if err != nil {
		d.fallbackTx.CancelWrite(1)
		d.fallbackTx = nil
	}
	return err
}

func (d *datagramSet) add(conn *quic.Conn, id uint32, target string, packetAddr bool, packetAllow func(string) bool, send func(frame) error, server bool, capacity int) *DatagramFlow {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.flows) >= capacity || d.flows[id] != nil {
		return nil
	}
	if d.flows == nil {
		d.flows = make(map[uint32]*DatagramFlow)
	}
	var fb func(frame) error
	if d.allowFallback {
		fb = func(f frame) error { return d.sendFallbackFrame(conn, f) }
	}
	f := newDatagramFlow(conn, id, target, packetAddr, packetAllow, send, fb, d.allowFallback, func() { d.mu.Lock(); delete(d.flows, id); d.mu.Unlock() }, server)
	d.flows[id] = f
	return f
}

func (d *datagramSet) get(id uint32) *DatagramFlow {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.flows[id]
}

func (d *datagramSet) deliver(id uint32, body []byte, fromStream bool) {
	f := d.get(id)
	if f == nil || !f.ready.Load() {
		return
	}
	if fromStream {
		if !f.allowStreamFallback.Load() || len(body) > quicDatagramFallbackMax {
			return
		}
	} else if len(body) > quicDatagramMaxWire {
		return
	}
	select {
	case <-f.done:
	case f.receive <- queuedDatagram{body, time.Now()}:
		f.lastActive.Store(time.Now().UnixNano())
	default:
	}
}

func (d *datagramSet) receive(ctx context.Context, conn *quic.Conn) {
	for {
		b, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if len(b) < 8 || b[0] != datagramFrame || b[1] != 0 || int(binary.BigEndian.Uint16(b[6:])) != len(b)-8 {
			continue
		}
		d.deliver(binary.BigEndian.Uint32(b[2:]), b[8:], false)
	}
}

// receiveUni accepts unidirectional fallback streams carrying oversized UDP datagrams that
// exceed the active QUIC path MTU (for example 1200+ B inner QUIC Initial packets or large DNS replies).
func (d *datagramSet) receiveUni(ctx context.Context, conn *quic.Conn) {
	for {
		stream, err := conn.AcceptUniStream(ctx)
		if err != nil {
			return
		}
		go func(s *quic.ReceiveStream) {
			var magic [1]byte
			if _, err := io.ReadFull(s, magic[:]); err != nil || magic[0] != quicDatagramFallbackMagic {
				s.CancelRead(1)
				return
			}
			for {
				f, err := readFrame(s)
				if err != nil {
					return
				}
				if f.kind != datagramFrame || f.id == 0 {
					s.CancelRead(1)
					return
				}
				d.deliver(f.id, f.body, true)
			}
		}(stream)
	}
}

func (d *datagramSet) reap(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			var expired []*DatagramFlow
			d.mu.Lock()
			for _, f := range d.flows {
				if now.Sub(time.Unix(0, f.lastActive.Load())) >= 120*time.Second {
					expired = append(expired, f)
				}
			}
			d.mu.Unlock()
			for _, f := range expired {
				_ = f.Close()
			}
		}
	}
}

func (d *datagramSet) control(f frame) (bool, error) {
	switch f.kind {
	case resetFrame, closeFrame:
		if f.id == 0 || len(f.body) != 10 || binary.BigEndian.Uint64(f.body[2:]) != 0 {
			return true, errProtocol
		}
		if flow := d.get(f.id); flow != nil {
			_ = flow.finish(true)
		}
		return true, nil
	case datagramLimitFrame:
		if f.id == 0 || len(f.body) != 2 || binary.BigEndian.Uint16(f.body) == 0 {
			return true, errProtocol
		}
		if flow := d.get(f.id); flow != nil {
			flow.updateLimit(uint32(binary.BigEndian.Uint16(f.body)))
		}
		return true, nil
	default:
		return false, nil
	}
}

func (l *clientLink) sendFrame(f frame) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	return l.sendFrameWriteLocked(f)
}

func (l *clientLink) sendFrameWriteLocked(f frame) error {
	_ = l.control.SetWriteDeadline(time.Now().Add(timeout))
	err := writeFrame(l.control, f)
	if err != nil {
		_ = l.conn.CloseWithError(1, "OProto control send failed")
	}
	return err
}

func (c *Client) OpenDatagram(ctx context.Context, r Request) (*DatagramFlow, error) {
	target, err := CanonicalTarget(r.Target)
	if err != nil {
		return nil, err
	}
	r.Target = target
	body, err := openBody(r, 0)
	if err != nil {
		return nil, err
	}
	link, err := c.getLink(ctx)
	if err != nil {
		return nil, err
	}
	link.writeMu.Lock()
	link.mu.Lock()
	if link.draining || link.packetCapacity == 0 || link.next >= ^uint32(0)-2 {
		link.mu.Unlock()
		link.writeMu.Unlock()
		return nil, errors.New("OProto datagrams are unavailable on this link")
	}
	id := link.next
	flow := link.packets.add(link.conn, id, target, r.PacketAddr, nil, link.sendFrame, false, link.packetCapacity)
	if flow == nil {
		link.mu.Unlock()
		link.writeMu.Unlock()
		return nil, errors.New("OProto datagram capacity exhausted")
	}
	link.next += 2
	link.mu.Unlock()
	err = link.sendFrameWriteLocked(frame{open, id, body})
	link.writeMu.Unlock()
	if err != nil {
		_ = flow.finish(false)
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case err = <-flow.openResult:
		if err == nil {
			return flow, nil
		}
	case <-wait.Done():
		err = wait.Err()
	case <-flow.done:
		err = net.ErrClosed
	case <-link.conn.Context().Done():
		err = net.ErrClosed
	}
	_ = flow.Close()
	return nil, err
}
