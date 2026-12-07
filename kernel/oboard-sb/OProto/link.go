// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/sagernet/quic-go"
)

const ALPN = "oproto/1"
const timeout = 10 * time.Second

func config(incoming int64, datagrams bool) *quic.Config {
	return &quic.Config{
		EnableDatagrams: datagrams, MaxDatagramFrameSize: 1500,
		HandshakeIdleTimeout: timeout, MaxIdleTimeout: time.Minute, KeepAlivePeriod: 20 * time.Second,
		MaxIncomingStreams: incoming, MaxIncomingUniStreams: 4,
		InitialStreamReceiveWindow: 512 << 10, MaxStreamReceiveWindow: 4 << 20,
		InitialConnectionReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 16 << 20,
	}
}

type Stream struct {
	*quic.Stream
	link        *quic.Conn
	prefix      *bytes.Reader
	closeOnce   sync.Once
	writeClosed atomic.Bool
	onClose     func()
	report      func(bool) error
	reportOnce  sync.Once
	openResult  chan bool
	reportErr   error
}

func (s *Stream) LocalAddr() net.Addr  { return s.link.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.link.RemoteAddr() }
func (s *Stream) Read(p []byte) (int, error) {
	if s.prefix != nil && s.prefix.Len() != 0 {
		return s.prefix.Read(p)
	}
	return s.Stream.Read(p)
}
func (s *Stream) CloseWrite() error {
	if s.writeClosed.Swap(true) {
		return nil
	}
	return s.Stream.Close()
}
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.Stream.CancelRead(0xf)
		if !s.writeClosed.Swap(true) {
			s.Stream.CancelWrite(0xf)
		}
		if s.onClose != nil {
			s.onClose()
		}
	})
	return nil
}
func (s *Stream) reportResult(success bool) error {
	if s.report == nil {
		return nil
	}
	s.reportOnce.Do(func() { s.reportErr = s.report(success) })
	return s.reportErr
}
func (s *Stream) ConnHandshakeSuccess(remote net.Conn) error {
	if next, ok := remote.(*Stream); ok && next.openResult != nil {
		go func() {
			select {
			case result := <-next.openResult:
				_ = s.reportResult(result)
				if !result {
					_ = s.Close()
				}
			case <-next.link.Context().Done():
				_ = s.reportResult(false)
				_ = s.Close()
			case <-s.link.Context().Done():
			}
		}()
		return nil
	}
	return s.reportResult(true)
}
func (s *Stream) HandshakeFailure(error) error { return s.reportResult(false) }

type Client struct {
	muxOff                  bool
	disableDatagrams        bool
	disableDatagramFallback bool
	handshakeTimeout        time.Duration
	tls                     *tls.Config
	dial                    func(context.Context) (net.Conn, error)
	mu                      sync.Mutex
	connect                 chan struct{}
	closed                  bool
	link                    *clientLink
}

type clientLink struct {
	streamActivation bool
	conn             *quic.Conn
	control          *quic.Stream
	writeMu          sync.Mutex
	mu               sync.Mutex
	next             uint32
	capacity         int
	active           int
	pending          map[uint32]*Stream
	packets          datagramSet
	packetCapacity   int
	draining         bool
}

type ClientOptions struct {
	MuxOff                  bool
	DisableDatagrams        bool
	DisableDatagramFallback bool
	HandshakeTimeout        time.Duration
}

func NewClient(tlsConfig *tls.Config, dial func(context.Context) (net.Conn, error), options ...ClientOptions) (*Client, error) {
	if tlsConfig == nil || tlsConfig.InsecureSkipVerify || tlsConfig.ServerName == "" ||
		len(tlsConfig.Certificates) == 0 || dial == nil {
		return nil, errors.New("OProto requires a verified server name, client certificate and dialer")
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.MinVersion = tls.VersionTLS13
	tlsConfig.NextProtos = []string{ALPN}
	if tlsConfig.Time == nil {
		tlsConfig.Time = currentTime
	}
	client := &Client{tls: tlsConfig, dial: dial, handshakeTimeout: timeout}
	if len(options) != 0 {
		client.muxOff = options[0].MuxOff
		client.disableDatagrams = options[0].DisableDatagrams
		client.disableDatagramFallback = options[0].DisableDatagramFallback
		if options[0].HandshakeTimeout > 0 {
			client.handshakeTimeout = options[0].HandshakeTimeout
		}
	}
	return client, nil
}

func (c *Client) connectLink(ctx context.Context) (*clientLink, error) {
	dialTimeout := c.handshakeTimeout
	if dialTimeout <= 0 {
		dialTimeout = timeout
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	socket, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	qcfg := config(-1, !c.disableDatagrams)
	qcfg.HandshakeIdleTimeout = dialTimeout
	conn, err := quic.DialConn(ctx, socket, c.tls, qcfg)
	if err != nil {
		socket.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() { socket.Close() })
	control, err := conn.OpenStreamSync(ctx)
	if err == nil {
		control.SetDeadline(time.Now().Add(dialTimeout))
		err = writeFrame(control, quicSettings(0, !c.disableDatagrams && conn.ConnectionState().SupportsDatagrams.Remote))
	}
	var capacity uint64
	var packetCapacity int
	var activation bool
	if err == nil {
		capacity, packetCapacity, activation, err = readSettings(control)
	}
	if err != nil || capacity == 0 && packetCapacity == 0 {
		conn.CloseWithError(1, "OProto negotiation failed")
		if err == nil {
			err = errProtocol
		}
		return nil, err
	}
	control.SetDeadline(time.Time{})
	if c.muxOff {
		capacity = min(capacity, 1)
	}
	link := &clientLink{streamActivation: activation, conn: conn, control: control, next: 1, capacity: int(capacity), pending: make(map[uint32]*Stream)}
	if !c.disableDatagrams && conn.ConnectionState().SupportsDatagrams.Remote {
		link.packetCapacity = packetCapacity
		link.packets.allowFallback = !c.disableDatagramFallback
		go link.packets.receive(conn.Context(), conn)
		go link.packets.receiveUni(conn.Context(), conn)
		go link.packets.reap(conn.Context())
	}
	go link.responses()
	return link, nil
}

func (c *Client) getLink(ctx context.Context) (*clientLink, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		if c.link != nil && c.link.conn.Context().Err() == nil {
			link := c.link
			c.mu.Unlock()
			return link, nil
		}
		if pending := c.connect; pending != nil {
			c.mu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		c.connect = make(chan struct{})
		c.mu.Unlock()
		link, err := c.connectLink(ctx)
		c.mu.Lock()
		if c.closed && link != nil {
			link.conn.CloseWithError(0, "")
			link = nil
			err = net.ErrClosed
		}
		c.link = link
		close(c.connect)
		c.connect = nil
		c.mu.Unlock()
		return link, err
	}
}

func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	link := c.link
	if link == nil {
		c.mu.Unlock()
		return
	}
	link.mu.Lock()
	link.packets.mu.Lock()
	udpCount := len(link.packets.flows)
	link.packets.mu.Unlock()
	idle := link.active == 0 && len(link.pending) == 0 && udpCount == 0
	link.mu.Unlock()
	if idle {
		c.link = nil
	}
	c.mu.Unlock()
	if idle {
		_ = link.conn.CloseWithError(0, "idle")
	}
}

func (c *Client) Reset() {
	c.mu.Lock()
	link := c.link
	c.link = nil
	c.mu.Unlock()
	if link != nil {
		_ = link.conn.CloseWithError(0, "reset")
	}
}

func (c *Client) Snapshot() OutboundSnapshot {
	c.mu.Lock()
	link := c.link
	c.mu.Unlock()
	snap := OutboundSnapshot{
		Transport:       "quic",
		ActiveTransport: "quic",
		MaxLinks:        1,
	}
	if link != nil && link.conn.Context().Err() == nil {
		link.mu.Lock()
		snap.ActiveLinks = 1
		if link.draining {
			snap.DrainingLinks = 1
		}
		snap.ActiveFlows = link.active
		link.mu.Unlock()
		link.packets.mu.Lock()
		snap.ActiveUDPFlows = len(link.packets.flows)
		snap.ActiveFlows += snap.ActiveUDPFlows
		link.packets.mu.Unlock()
	}
	return snap
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.link != nil {
		return c.link.conn.CloseWithError(0, "")
	}
	return nil
}

func (c *Client) Open(ctx context.Context, r Request) (*Stream, error) {
	if _, err := openBody(r, 0); err != nil {
		return nil, err
	}
	l, err := c.getLink(ctx)
	if err != nil {
		return nil, err
	}
	l.writeMu.Lock()
	l.mu.Lock()
	if err = ctx.Err(); err != nil {
		l.mu.Unlock()
		l.writeMu.Unlock()
		return nil, err
	}
	if l.draining || l.active >= l.capacity || len(l.pending) >= l.capacity || l.next >= ^uint32(0)-2 {
		l.mu.Unlock()
		l.writeMu.Unlock()
		return nil, errors.New("OProto link capacity exhausted")
	}
	stream, err := l.conn.OpenStream()
	if err != nil {
		l.mu.Unlock()
		l.writeMu.Unlock()
		return nil, err
	}
	id := l.next
	l.next += 2
	s := &Stream{Stream: stream, link: l.conn, openResult: make(chan bool, 1), onClose: func() { l.mu.Lock(); l.active--; l.mu.Unlock() }}
	body, _ := openBody(r, uint64(stream.StreamID()))
	l.pending[id] = s
	l.active++
	l.mu.Unlock()
	err = l.sendFrameWriteLocked(frame{open, id, body})
	l.writeMu.Unlock()
	if err != nil {
		l.mu.Lock()
		delete(l.pending, id)
		l.mu.Unlock()
		_ = s.Close()
		return nil, err
	}
	if l.streamActivation {
		deadline := time.Now().Add(timeout)
		if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
			deadline = limit
		}
		_ = stream.SetWriteDeadline(deadline)
		err = writeAll(stream, []byte{streamActivationByte})
		_ = stream.SetWriteDeadline(time.Time{})
		if err != nil {
			l.mu.Lock()
			delete(l.pending, id)
			l.mu.Unlock()
			_ = s.Close()
			return nil, err
		}
	}
	return s, nil
}

func (l *clientLink) responses() {
	defer l.conn.CloseWithError(1, "OProto control ended")
	for {
		f, err := readFrame(l.control)
		if err != nil {
			return
		}
		if f.kind >= 0x80 {
			continue
		}
		if f.kind == goAway && f.id == 0 && len(f.body) == 6 {
			l.mu.Lock()
			l.draining = true
			l.mu.Unlock()
			continue
		}
		if handled, err := l.packets.control(f); handled {
			if err != nil {
				return
			}
			continue
		}
		if packet := l.packets.get(f.id); packet != nil {
			switch f.kind {
			case openOK:
				if len(f.body) != 2 || binary.BigEndian.Uint16(f.body) == 0 || !packet.ready.CompareAndSwap(false, true) {
					return
				}
				packet.updateLimit(uint32(binary.BigEndian.Uint16(f.body)))
				select {
				case packet.openResult <- nil:
				default:
				}
			case openErr:
				if len(f.body) != 10 || binary.BigEndian.Uint64(f.body[2:]) != 0 || packet.ready.Load() {
					return
				}
				select {
				case packet.openResult <- errors.New("OProto datagram open rejected"):
				default:
				}
				_ = packet.finish(false)
			default:
				return
			}
			continue
		}
		if f.kind == openOK && len(f.body) == 2 && binary.BigEndian.Uint16(f.body) != 0 {
			continue
		}
		switch f.kind {
		case openOK:
			if len(f.body) != 2 || binary.BigEndian.Uint16(f.body) != 0 {
				return
			}
		case openErr:
			if len(f.body) != 10 || binary.BigEndian.Uint64(f.body[2:]) != 0 {
				return
			}
		default:
			return
		}
		l.mu.Lock()
		s := l.pending[f.id]
		delete(l.pending, f.id)
		l.mu.Unlock()
		if s == nil {
			l.mu.Lock()
			issued := f.id%2 == 1 && f.id < l.next
			l.mu.Unlock()
			if issued {
				continue
			}
			return
		}
		select {
		case s.openResult <- f.kind == openOK:
		default:
		}
		if f.kind == openErr {
			s.Close()
		}
	}
}

type Policy struct {
	Fingerprint  string   `json:"client_sha256"`
	Route        uint64   `json:"route_id"`
	Grant        uint64   `json:"grant_ref"`
	Target       string   `json:"target,omitempty"`
	Targets      []string `json:"targets,omitempty"`
	DenyTargets  []string `json:"deny_targets,omitempty"`
	AllowPrivate bool     `json:"allow_private,omitempty"`
	RouteTag     string   `json:"route_tag,omitempty"`
	AllowTCP     *bool    `json:"allow_tcp,omitempty"`
	AllowUDP     *bool    `json:"allow_udp,omitempty"`
	ExpiresAt    int64    `json:"expires_at,omitempty"`
}

type policyKey struct {
	peer         [32]byte
	route, grant uint64
}

type Handler func(context.Context, *Stream, Request)

type Server struct {
	tls         *tls.Config
	allowed     map[policyKey][]TargetPolicy
	datagrams   DatagramHandler
	activeLinks atomic.Int64
	activeFlows atomic.Int64
}

func (s *Server) Snapshot() InboundSnapshot {
	return InboundSnapshot{
		Transport:   "quic",
		NativeUDP:   s.datagrams != nil,
		PeerCount:   len(s.allowed),
		ActiveLinks: int(s.activeLinks.Load()),
		ActiveFlows: int(s.activeFlows.Load()),
	}
}

func NewServer(tlsConfig *tls.Config, policies []Policy, datagrams ...DatagramHandler) (*Server, error) {
	if tlsConfig == nil || tlsConfig.ClientCAs == nil || len(tlsConfig.Certificates) == 0 {
		return nil, errors.New("OProto requires a server certificate and client CA")
	}
	allowed := make(map[policyKey][]TargetPolicy, len(policies))
	for _, p := range policies {
		fingerprint, err := hex.DecodeString(p.Fingerprint)
		if err != nil || len(fingerprint) != 32 || p.Route == 0 || p.Grant == 0 {
			return nil, errors.New("invalid OProto peer policy")
		}
		compiled, err := compileTargetPolicy(p.Target, p.Targets, p.DenyTargets, p.AllowPrivate, p.AllowTCP, p.AllowUDP, p.RouteTag, p.ExpiresAt)
		if err != nil {
			return nil, errors.New("invalid OProto peer policy")
		}
		key := policyKey{[32]byte(fingerprint), p.Route, p.Grant}
		allowed[key] = append(allowed[key], compiled)
	}
	if len(allowed) == 0 {
		return nil, errors.New("OProto requires an explicit peer policy")
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.MinVersion = tls.VersionTLS13
	tlsConfig.NextProtos = []string{ALPN}
	tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	tlsConfig.SessionTicketsDisabled = true
	if tlsConfig.Time == nil {
		tlsConfig.Time = currentTime
	}
	server := &Server{tls: tlsConfig, allowed: allowed}
	if len(datagrams) > 0 {
		server.datagrams = datagrams[0]
	}
	return server, nil
}

func (s *Server) Listen(socket net.PacketConn) (*quic.Listener, error) {
	return quic.Listen(socket, s.tls, config(maxFlows+1, s.datagrams != nil))
}

func (s *Server) Serve(ctx context.Context, listener *quic.Listener, handler Handler) error {
	ctx, cancel := context.WithCancel(ctx)
	defer listener.Close()
	var handlers sync.WaitGroup
	defer func() { cancel(); handlers.Wait() }()
	slots := make(chan struct{}, maxServerTCPLinks)
	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			handlers.Go(func() {
				defer func() { <-slots }()
				s.activeLinks.Add(1)
				defer s.activeLinks.Add(-1)
				serveLink(ctx, conn, s.allowed, handler, s.datagrams, &s.activeFlows)
			})
		default:
			conn.CloseWithError(0xa, "OProto link limit")
		}
	}
}

type pendingFlow struct {
	request Request
	flowID  uint32
	initial []byte
	expires time.Time
}

func authorizeQUIC(allowed map[policyKey][]TargetPolicy, peer [32]byte, r Request, isDatagram bool) (string, bool) {
	for _, policy := range allowed[policyKey{peer, r.Route, r.Grant}] {
		if policy.AllowRequest(r.Target, isDatagram) {
			return policy.RouteTag, true
		}
	}
	return "", false
}

func serveLink(parent context.Context, conn *quic.Conn, allowed map[policyKey][]TargetPolicy, handler Handler, handleDatagram DatagramHandler, activeCounter *atomic.Int64) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(conn.Context(), cancel)
	defer stop()
	defer conn.CloseWithError(0, "OProto control ended")
	state := conn.ConnectionState().TLS
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return
	}
	peer := sha256.Sum256(state.PeerCertificates[0].Raw)
	trusted := false
	for permission := range allowed {
		if permission.peer == peer {
			trusted = true
			break
		}
	}
	if !trusted {
		return
	}
	handshake, stopHandshake := context.WithTimeout(ctx, timeout)
	control, err := conn.AcceptStream(handshake)
	stopHandshake()
	if err != nil || control.StreamID() != 0 {
		return
	}
	control.SetDeadline(time.Now().Add(timeout))
	_, packetCapacity, activation, err := readSettings(control)
	if err != nil {
		return
	}
	enableDatagrams := handleDatagram != nil && packetCapacity > 0 && conn.ConnectionState().SupportsDatagrams.Remote
	if err = writeFrame(control, quicSettings(maxFlows, enableDatagrams)); err != nil {
		return
	}
	control.SetDeadline(time.Time{})
	var sendMu sync.Mutex
	reply := func(f frame) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		control.SetWriteDeadline(time.Now().Add(timeout))
		err := writeFrame(control, f)
		if err != nil {
			conn.CloseWithError(1, "OProto control send failed")
		}
		return err
	}
	reject := func(id uint32, code uint16) error {
		return reply(frame{openErr, id, binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint16(nil, code), 0)})
	}
	var packets datagramSet
	if enableDatagrams {
		packets.allowFallback = true
		go packets.receive(ctx, conn)
		go packets.receiveUni(ctx, conn)
		go packets.reap(ctx)
	}
	frames := make(chan frame)
	streams := make(chan *quic.Stream)
	go func() {
		defer close(frames)
		for {
			f, err := readFrame(control)
			if err != nil {
				return
			}
			select {
			case frames <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		defer close(streams)
		for {
			s, err := conn.AcceptStream(ctx)
			if err != nil {
				return
			}
			select {
			case streams <- s:
			case <-ctx.Done():
				return
			}
		}
	}()
	requests := make(map[uint64]pendingFlow)
	unbound := make(map[uint64]*quic.Stream)
	unboundExpiry := make(map[uint64]time.Time)
	var initialQueued int
	var lastID uint32
	var lastStream uint64
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	active := make(chan struct{}, maxFlows)
	start := func(p pendingFlow, s *quic.Stream) {
		select {
		case active <- struct{}{}:
		default:
			_ = reject(p.flowID, 0xa)
			s.CancelRead(0xa)
			s.CancelWrite(0xa)
			return
		}
		flowCtx, flowCancel := context.WithCancel(ctx)
		stopStreamCancel := context.AfterFunc(s.Context(), flowCancel)
		flow := &Stream{Stream: s, link: conn, prefix: bytes.NewReader(p.initial), onClose: func() {
			stopStreamCancel()
			flowCancel()
			<-active
			if activeCounter != nil {
				activeCounter.Add(-1)
			}
		}}
		if activeCounter != nil {
			activeCounter.Add(1)
		}
		flow.report = func(ok bool) error {
			if ok {
				return reply(frame{openOK, p.flowID, []byte{0, 0}})
			}
			return reject(p.flowID, 7)
		}
		go func() {
			if activation {
				_ = s.SetReadDeadline(time.Now().Add(timeout))
				var mark [1]byte
				_, err := io.ReadFull(s, mark[:])
				_ = s.SetReadDeadline(time.Time{})
				if err != nil || mark[0] != streamActivationByte {
					_ = reject(p.flowID, 1)
					_ = flow.Close()
					return
				}
			}
			// flowCtx stays live until flow.Close() or QUIC stream cancellation (handler may return asynchronously).
			handler(flowCtx, flow, p.request)
		}()
	}
	for {
		select {
		case <-ctx.Done():
			_ = reply(frame{goAway, 0, goAwayBody(0, lastID)})
			return
		case f, ok := <-frames:
			if !ok {
				return
			}
			if f.kind >= 0x80 {
				continue
			}
			if handled, err := packets.control(f); handled {
				if err != nil {
					return
				}
				continue
			}
			if f.kind != open || f.id <= lastID || f.id%2 != 1 {
				return
			}
			lastID = f.id
			r, id, initial, err := parseOpen(f.body)
			if err != nil {
				return
			}
			if id == 0 {
				if !enableDatagrams {
					_ = reject(f.id, 0xd)
					continue
				}
				routeTag, ok := authorizeQUIC(allowed, peer, r, true)
				if !ok {
					_ = reject(f.id, 2)
					continue
				}
				r.RouteTag = routeTag
				var packetAllow func(string) bool
				if r.PacketAddr {
					routeID, grantRef, hopLimit := r.Route, r.Grant, r.HopLimit
					packetAllow = func(dst string) bool {
						_, allowedPacket := authorizeQUIC(allowed, peer, Request{Route: routeID, Grant: grantRef, HopLimit: hopLimit, Target: dst}, true)
						return allowedPacket
					}
				}
				packet := packets.add(conn, f.id, r.Target, r.PacketAddr, packetAllow, reply, true, maxDatagramFlows)
				if packet == nil {
					_ = reject(f.id, 0xa)
					continue
				}
				flowCtx, flowCancel := context.WithCancel(ctx)
				go func() {
					select {
					case <-packet.done:
						flowCancel()
					case <-flowCtx.Done():
					}
				}()
				go handleDatagram(flowCtx, packet, r)
				continue
			}
			if id <= lastStream {
				return
			}
			lastStream = id
			s := unbound[id]
			delete(unbound, id)
			delete(unboundExpiry, id)
			routeTag, ok := authorizeQUIC(allowed, peer, r, false)
			if !ok || len(requests) >= maxFlows ||
				initialQueued+len(initial) > 16384 {
				_ = reject(f.id, 2)
				if s != nil {
					s.CancelRead(2)
					s.CancelWrite(2)
				}
				continue
			}
			r.RouteTag = routeTag
			p := pendingFlow{r, f.id, initial, time.Now().Add(timeout)}
			if s == nil {
				requests[id] = p
				initialQueued += len(initial)
			} else {
				start(p, s)
			}
		case s, ok := <-streams:
			if !ok {
				return
			}
			id := uint64(s.StreamID())
			if p, ok := requests[id]; ok {
				delete(requests, id)
				initialQueued -= len(p.initial)
				start(p, s)
				continue
			}
			if id <= lastStream || len(unbound) >= maxFlows {
				s.CancelRead(0xf)
				s.CancelWrite(0xf)
				continue
			}
			unbound[id] = s
			unboundExpiry[id] = time.Now().Add(timeout)
		case now := <-tick.C:
			for id, p := range requests {
				if !now.Before(p.expires) {
					delete(requests, id)
					initialQueued -= len(p.initial)
					_ = reject(p.flowID, 9)
				}
			}
			for id, expiry := range unboundExpiry {
				if !now.Before(expiry) {
					s := unbound[id]
					s.CancelRead(0xf)
					s.CancelWrite(0xf)
					delete(unbound, id)
					delete(unboundExpiry, id)
				}
			}
		}
	}
}

func Relay(left, right net.Conn) {
	var wg sync.WaitGroup
	copyDirection := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err != nil {
			left.Close()
			right.Close()
			return
		}
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Go(func() { copyDirection(left, right) })
	copyDirection(right, left)
	wg.Wait()
}
