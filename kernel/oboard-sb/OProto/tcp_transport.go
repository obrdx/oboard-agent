// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	QuicModeAllow       = "allow"
	QuicModeRejectOnUoT = "reject_on_uot"
	QuicModeReject      = "reject"
)

var errQUICRejected = errors.New("OProto QUIC over UDP/443 rejected by policy")

func ValidateQuicMode(mode string) error {
	switch mode {
	case "", QuicModeAllow, QuicModeRejectOnUoT, QuicModeReject:
		return nil
	default:
		return errors.New("invalid OProto quic_mode")
	}
}

func isQUICTarget(target string) bool {
	_, port, err := net.SplitHostPort(target)
	return err == nil && port == "443"
}

type NativeUDPOptions struct {
	Dial     func(context.Context) (net.Conn, error)
	Required bool
}

type TCPClient struct {
	authority  *ManagedAuthority
	shaping    resolvedShaping
	native     NativeUDPOptions
	quicMode   string
	dial       func(context.Context) (net.Conn, error)
	credential PSKCredential
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	links      []*TCPLink
	muxOff     bool
	maxLinks   int
}

func NewTCPClient(ctx context.Context, p PSKCredential, muxOff bool, dial func(context.Context) (net.Conn, error), native ...NativeUDPOptions) *TCPClient {
	ctx, cancel := context.WithCancel(ctx)
	shaping, _ := resolveShaping(nil)
	client := &TCPClient{dial: dial, credential: p, ctx: ctx, cancel: cancel, muxOff: muxOff, maxLinks: 4, shaping: shaping}
	if len(native) != 0 {
		client.native = native[0]
	}
	return client
}

// SetManagedAuthority must be called before opening a flow.
func (c *TCPClient) SetManagedAuthority(authority *ManagedAuthority) {
	c.authority = authority
}

// SetShaping configures Snell-inspired dynamic record sizing, optional padding, and pacing.
func (c *TCPClient) SetShaping(cfg *ShapingConfig) error {
	resolved, err := resolveShaping(cfg)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.shaping = resolved
	c.mu.Unlock()
	return nil
}

// SetMaxLinks overrides the per-adjacency TCP link pool limit (1..16, default 4).
func (c *TCPClient) SetMaxLinks(n int) {
	if n > 0 && n <= 16 {
		c.mu.Lock()
		c.maxLinks = n
		c.mu.Unlock()
	}
}

// SetQuicMode configures how UDP/443 (QUIC) destinations are handled:
//   - "" / "allow": allow over native UDP or UoT fallback (default);
//   - "reject_on_uot": allow over healthy native UDP, reject when degraded to UoT so clients fall back to HTTP/2 over TCP;
//   - "reject": always reject UDP/443.
func (c *TCPClient) SetQuicMode(mode string) error {
	if err := ValidateQuicMode(mode); err != nil {
		return err
	}
	if mode == "" {
		mode = QuicModeAllow
	}
	c.mu.Lock()
	c.quicMode = mode
	c.mu.Unlock()
	return nil
}

func (c *TCPClient) getQuicMode() string {
	c.mu.Lock()
	mode := c.quicMode
	c.mu.Unlock()
	if mode == "" {
		return QuicModeAllow
	}
	return mode
}

func (c *TCPClient) Start() {
	if c.authority != nil {
		c.authority.start(c.ctx, c.credential.Handle)
	}
}

// Stats aggregates payload, wire, and padding byte counters across active links.
func (c *TCPClient) Stats() LinkStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	var total LinkStats
	for _, link := range c.links {
		st := link.Stats()
		total.PayloadBytesSent += st.PayloadBytesSent
		total.WireBytesSent += st.WireBytesSent
		total.PaddingBytesSent += st.PaddingBytesSent
		total.RecordsSent += st.RecordsSent
		total.ShapedRecords += st.ShapedRecords
	}
	return total
}

func (c *TCPClient) Open(ctx context.Context, r Request) (*TCPFlow, error) {
	return c.open(ctx, r, false)
}

func (c *TCPClient) OpenPacket(ctx context.Context, r Request) (*TCPFlow, error) {
	return c.open(ctx, r, true)
}

func (c *TCPClient) open(ctx context.Context, r Request, packet bool) (*TCPFlow, error) {
	if packet {
		mode := c.getQuicMode()
		if mode == QuicModeReject && isQUICTarget(r.Target) {
			return nil, errQUICRejected
		}
		if mode == QuicModeRejectOnUoT && c.native.Dial == nil && isQUICTarget(r.Target) {
			return nil, errQUICRejected
		}
	}
	for attempts := 0; attempts < 4; attempts++ {
		var request *Request
		preferUOT := packet && c.native.Dial == nil
		if !packet {
			request = &r
		}
		link, earlyFlow, err := c.getLink(ctx, request, preferUOT)
		if err != nil {
			return nil, err
		}
		if earlyFlow != nil {
			return earlyFlow, nil
		}
		var flow *TCPFlow
		if packet {
			nativeReady := false
			autoFallback := !c.native.Required
			if link.nativeUDP != nil && !preferUOT {
				if c.native.Required {
					probe, cancel := context.WithTimeout(ctx, 4*time.Second)
					err = link.nativeUDP.await(probe, false)
					cancel()
					nativeReady = err == nil
				} else {
					err = link.nativeUDP.await(ctx, true)
					nativeReady = err == nil
				}
			}
			if c.native.Required && !nativeReady {
				return nil, errNativeUDPUnavailable
			}
			if !nativeReady && c.getQuicMode() == QuicModeRejectOnUoT && isQUICTarget(r.Target) {
				return nil, errQUICRejected
			}
			if nativeReady {
				// Mode 1 (strict native) when Required, or mode 3 (native + seamless UoT fallback) when auto.
				flow, err = link.openPacket(ctx, r, true, autoFallback)
			} else {
				// Isolate UoT onto a dedicated TCP carrier when existing links carry bulk TCP streams.
				uotLink := link
				if !c.muxOff && c.maxLinks >= 2 && linkHasActiveStreams(link) {
					if isolated, _, isoErr := c.getLink(ctx, nil, true); isoErr == nil && isolated != nil {
						uotLink = isolated
					}
				}
				flow, err = uotLink.openPacket(ctx, r, false, false)
			}
		} else {
			flow, err = link.Open(ctx, r)
		}
		// Capacity rejection precedes OPEN. Never replay requests that reached the link.
		if !errors.Is(err, errTCPLinkCapacity) {
			if err == nil && packet && flow != nil {
				flow.quicMode = c.getQuicMode()
			}
			return flow, err
		}
	}
	return nil, errTCPLinkCapacity
}

func linkHasActiveStreams(link *TCPLink) bool {
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, f := range link.flows {
		if !f.packet && !f.aborted && !f.localFinal && !f.remoteFinal {
			return true
		}
	}
	return false
}

func (c *TCPClient) getLink(ctx context.Context, request *Request, preferUOT bool) (*TCPLink, *TCPFlow, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ctx.Err(); err != nil {
		return nil, nil, err
	}
	var selected *TCPLink
	bestLoad := maxFlows + 1
	bestHasUOT := false
	bestHasStreams := false
	var dedicatedUOT *TCPLink
	dedicatedUOTLoad := maxFlows + 1
	var fallbackAny *TCPLink
	fallbackAnyLoad := maxFlows + 1
	kept := c.links[:0]
	for _, link := range c.links {
		link.mu.Lock()
		closed := link.closed
		totalFlows := len(link.flows)
		load := 0
		streamLoad := 0
		uotLoad := 0
		for _, f := range link.flows {
			if !f.aborted && !f.localFinal && !f.remoteFinal {
				load++
				if f.packet && !f.native {
					uotLoad++
				} else if !f.packet {
					streamLoad++
				}
			}
		}
		isUOTDedicated := link.uotDedicated
		available := !closed && !link.draining && totalFlows < link.capacity
		link.mu.Unlock()
		if closed {
			continue
		}
		kept = append(kept, link)
		if !available {
			continue
		}
		if load < fallbackAnyLoad {
			fallbackAny = link
			fallbackAnyLoad = load
		}
		if preferUOT {
			if isUOTDedicated && load < dedicatedUOTLoad {
				dedicatedUOT = link
				dedicatedUOTLoad = load
			}
			if streamLoad == 0 && load < bestLoad {
				selected = link
				bestLoad = load
				bestHasStreams = false
			}
		} else {
			if isUOTDedicated {
				continue
			}
			if load < bestLoad {
				selected = link
				bestLoad = load
				bestHasUOT = uotLoad > 0
				bestHasStreams = streamLoad > 0
			}
		}
	}
	clear(c.links[len(kept):])
	c.links = kept

	if preferUOT {
		if dedicatedUOT != nil {
			return dedicatedUOT, nil, nil
		}
		if selected != nil && !bestHasStreams {
			if len(c.links) > 1 {
				selected.mu.Lock()
				selected.uotDedicated = true
				selected.mu.Unlock()
			}
			return selected, nil, nil
		}
		if c.muxOff || c.maxLinks < 2 || len(c.links) >= c.maxLinks {
			if fallbackAny != nil {
				return fallbackAny, nil, nil
			}
		}
		// Fall through to open a dedicated UoT link isolated from active bulk TCP streams.
	} else {
		// Keep bulk TCP streams off a link already carrying active UoT traffic when pool space exists.
		avoidUOTOverlap := request != nil && bestHasUOT && !c.muxOff && len(c.links) < c.maxLinks
		// In auto Mux mode, spread high-concurrency STREAM traffic across the bounded pool
		// once existing links each carry multiple active flows.
		if selected != nil && !avoidUOTOverlap && (request == nil || c.muxOff || bestLoad < 2 || len(c.links) >= c.maxLinks) {
			return selected, nil, nil
		}
		if len(c.links) >= c.maxLinks {
			if selected != nil {
				return selected, nil, nil
			}
			if fallbackAny != nil {
				return fallbackAny, nil, nil
			}
			return nil, nil, errors.New("OProto TCP link pool capacity exhausted")
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	socket, err := c.dial(dialCtx)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(dialCtx, func() { _ = socket.Close() })
	var hub *NativeUDPHub
	var expected netip.AddrPort
	if c.native.Dial != nil && !preferUOT {
		udp, udpErr := c.native.Dial(dialCtx)
		if udpErr == nil {
			expected, udpErr = netip.ParseAddrPort(udp.RemoteAddr().String())
			if udpErr == nil {
				expected = netip.AddrPortFrom(expected.Addr().Unmap(), expected.Port())
				hub = NewNativeUDPHub(connectedUDPSocket{udp, expected})
			} else {
				_ = udp.Close()
			}
		}
		if c.native.Required && udpErr != nil {
			stop()
			_ = socket.Close()
			return nil, nil, udpErr
		}
	}
	shaper := newTrafficShaper(c.shaping)
	var link *TCPLink
	var flow *TCPFlow
	var epoch [16]byte
	if c.authority != nil && request != nil {
		epoch = c.authority.currentEpoch()
	}
	if epoch == [16]byte{} {
		link, err = openTCPLink(c.ctx, socket, c.credential, hub, expected, c.muxOff, request, shaper)
		if err == nil && request != nil {
			link.mu.Lock()
			flow = link.flows[1]
			link.mu.Unlock()
			if flow == nil {
				_ = link.Close()
				err = net.ErrClosed
			}
		}
	} else {
		var early []byte
		early, err = makeEarlyOpen(*request, nil, hub != nil)
		if err == nil {
			br := bufio.NewReaderSize(socket, tcpReadBufferSize)
			var keys tcpKeys
			keys, err = startEarlyTCPClient(socket, br, c.credential, early, epoch, c.authority.clearEpoch)
			if err == nil {
				link, err = startTCPLinkEx(c.ctx, socket, keys, nil, nil, hub, expected, hub != nil, c.muxOff, false, shaper)
			}
		}
		if err != nil {
			_ = socket.Close()
			if hub != nil {
				_ = hub.Close()
			}
		} else {
			link.mu.Lock()
			flow = link.flows[1]
			link.mu.Unlock()
			if flow == nil {
				_ = link.Close()
				err = net.ErrClosed
			}
		}
	}
	if !stop() && err == nil {
		_ = link.Close()
		return nil, nil, dialCtx.Err()
	}
	if err != nil {
		return nil, nil, err
	}
	if preferUOT && !c.muxOff && c.maxLinks >= 2 {
		link.mu.Lock()
		link.uotDedicated = true
		link.mu.Unlock()
	}
	c.links = append(c.links, link)
	return link, flow, nil
}

func (c *TCPClient) Close() error {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	var result error
	for _, link := range c.links {
		result = errors.Join(result, link.Close())
	}
	c.links = nil
	return result
}

func EncodePSKCredential(p PSKCredential) string {
	m := append([]byte{1}, p.Handle[:]...)
	m = append(m, p.Key[:]...)
	m = append(m, p.ClientID[:]...)
	m = append(m, p.ServerID[:]...)
	m = binary.BigEndian.AppendUint64(m, p.Route)
	m = binary.BigEndian.AppendUint64(m, p.Grant)
	return base64.RawURLEncoding.EncodeToString(m)
}

func ParsePSKCredential(value string) (PSKCredential, error) {
	if len(value) != 98 {
		return PSKCredential{}, errors.New("invalid OProto PSK credential data")
	}
	p, err := ParseShareURI("oproto://" + PSKMethod + ":" + value + "@credential.invalid:1/")
	if err != nil {
		return PSKCredential{}, errors.New("invalid OProto PSK credential data")
	}
	return p.Credential, nil
}

type TCPPeerConfig struct {
	Credential   string             `json:"credential"`
	Target       string             `json:"target,omitempty"`
	Targets      []string           `json:"targets,omitempty"`
	DenyTargets  []string           `json:"deny_targets,omitempty"`
	AllowPrivate bool               `json:"allow_private,omitempty"`
	RouteTag     string             `json:"route_tag,omitempty"`
	AllowTCP     *bool              `json:"allow_tcp,omitempty"`
	AllowUDP     *bool              `json:"allow_udp,omitempty"`
	ExpiresAt    int64              `json:"expires_at,omitempty"`
	Routes       []RoutePolicyEntry `json:"routes,omitempty"`
}

func ParseTCPPeers(config []TCPPeerConfig) (map[[8]byte]TCPPeer, error) {
	peers := make(map[[8]byte]TCPPeer, len(config))
	for _, item := range config {
		p, err := ParsePSKCredential(item.Credential)
		if err != nil {
			return nil, err
		}
		if _, exists := peers[p.Handle]; exists {
			return nil, errors.New("duplicate OProto key handle")
		}
		policies := make(map[routeGrantKey]TargetPolicy, 1+len(item.Routes))
		if item.Target != "" || len(item.Targets) > 0 {
			primary, err := compileTargetPolicy(item.Target, item.Targets, item.DenyTargets, item.AllowPrivate, item.AllowTCP, item.AllowUDP, item.RouteTag, item.ExpiresAt)
			if err != nil {
				return nil, err
			}
			policies[routeGrantKey{p.Route, p.Grant}] = primary
		}
		for _, route := range item.Routes {
			if route.Route == 0 || route.Grant == 0 {
				return nil, errors.New("OProto peer route requires nonzero route_id and grant_ref")
			}
			key := routeGrantKey{route.Route, route.Grant}
			if _, dup := policies[key]; dup {
				return nil, errors.New("duplicate OProto route_id/grant_ref policy")
			}
			compiled, err := compileTargetPolicy(route.Target, route.Targets, route.DenyTargets, route.AllowPrivate, route.AllowTCP, route.AllowUDP, route.RouteTag, route.ExpiresAt)
			if err != nil {
				return nil, err
			}
			policies[key] = compiled
		}
		if len(policies) == 0 {
			return nil, errors.New("OProto native TCP peer requires target, targets, or routes")
		}
		var canonicalSingle string
		if item.Target != "" && len(item.Targets) == 0 && len(item.Routes) == 0 {
			if c, err := CanonicalTarget(item.Target); err == nil {
				canonicalSingle = c
			}
		}
		peers[p.Handle] = TCPPeer{Credential: p, Target: canonicalSingle, Policies: policies}
	}
	if len(peers) == 0 {
		return nil, errors.New("OProto native TCP requires an explicit peer policy")
	}
	return peers, nil
}

type TCPServerOptions struct {
	Authority *ManagedAuthority
	Hub       *NativeUDPHub
	Shaping   *ShapingConfig
}

func ServeTCP(ctx context.Context, listener net.Listener, peers map[[8]byte]TCPPeer, handler TCPHandler, hubs ...*NativeUDPHub) error {
	return ServeManagedTCP(ctx, listener, peers, handler, nil, hubs...)
}

func ServeManagedTCP(ctx context.Context, listener net.Listener, peers map[[8]byte]TCPPeer, handler TCPHandler, authority *ManagedAuthority, hubs ...*NativeUDPHub) error {
	var hub *NativeUDPHub
	if len(hubs) != 0 {
		hub = hubs[0]
	}
	return ServeTCPWithOptions(ctx, listener, peers, handler, TCPServerOptions{Authority: authority, Hub: hub})
}

func ServeTCPWithOptions(ctx context.Context, listener net.Listener, peers map[[8]byte]TCPPeer, handler TCPHandler, opts TCPServerOptions) error {
	resolvedShaping, err := resolveShaping(opts.Shaping)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	var links sync.WaitGroup
	defer func() { cancel(); links.Wait() }()
	if opts.Authority != nil {
		handles := make([][8]byte, 0, len(peers))
		for handle := range peers {
			handles = append(handles, handle)
		}
		opts.Authority.StartReceiver(ctx, handles)
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	slots := make(chan struct{}, 128)
	for {
		c, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			links.Go(func() {
				defer func() { <-slots }()
				stop := context.AfterFunc(ctx, func() { _ = c.Close() })
				defer stop()
				shaper := newTrafficShaper(resolvedShaping)
				if opts.Hub != nil {
					_ = serveTCPLink(ctx, c, peers, handler, opts.Authority, shaper, opts.Hub)
				} else {
					_ = serveTCPLink(ctx, c, peers, handler, opts.Authority, shaper)
				}
			})
		default:
			_ = c.Close()
		}
	}
}

type connectedUDPSocket struct {
	net.Conn
	peer netip.AddrPort
}

func (s connectedUDPSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := s.Read(b)
	return n, s.RemoteAddr(), err
}

func (s connectedUDPSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, err := s.Read(b)
	return n, s.peer, err
}

func (s connectedUDPSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	candidate, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return 0, errNativeUDPUnavailable
	}
	return s.WriteToUDPAddrPort(b, netip.AddrPortFrom(candidate.Addr().Unmap(), candidate.Port()))
}

func (s connectedUDPSocket) WriteToUDPAddrPort(b []byte, candidate netip.AddrPort) (int, error) {
	if candidate != s.peer {
		return 0, errNativeUDPUnavailable
	}
	return s.Write(b)
}
