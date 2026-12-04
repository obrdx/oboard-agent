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
	"sync/atomic"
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

const (
	defaultTCPMaxLinks                = 8
	maxTCPMaxLinks                    = 32
	maxServerTCPLinks                 = 1024
	downstreamUDPUnsupportedCooldown  = 30 * time.Second
)

// OutboundSnapshot reports live OProto outbound transport, pool, UDP health, and shaping diagnostics.
type OutboundSnapshot struct {
	Tag                      string    `json:"tag,omitempty"`
	Transport                string    `json:"transport"`
	ActiveTransport          string    `json:"active_transport"`
	UDPMode                  string    `json:"udp_mode,omitempty"`
	QuicMode                 string    `json:"quic_mode,omitempty"`
	MaxLinks                 int       `json:"max_links"`
	ActiveLinks              int       `json:"active_links"`
	DrainingLinks            int       `json:"draining_links"`
	DialingLinks             int       `json:"dialing_links"`
	ActiveFlows              int       `json:"active_flows"`
	ActiveUDPFlows           int       `json:"active_udp_flows"`
	NativeUDPState           string    `json:"native_udp_state,omitempty"`
	NativeUDPMTU             int       `json:"native_udp_mtu,omitempty"`
	DownstreamUDPUnsupported bool      `json:"downstream_udp_unsupported,omitempty"`
	Stats                    LinkStats `json:"stats"`
}

// InboundSnapshot reports live OProto inbound peer and connection diagnostics.
type InboundSnapshot struct {
	Tag          string `json:"tag,omitempty"`
	Transport    string `json:"transport"`
	NativeUDP    bool   `json:"native_udp"`
	ManagedUsers bool   `json:"managed_users"`
	PeerCount    int    `json:"peer_count"`
	ActiveLinks  int    `json:"active_links"`
	ActiveFlows  int    `json:"active_flows"`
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
	dialing    int
	dialDone   chan struct{}
	muxOff                        bool
	maxLinks                      int
	downstreamUDPUnsupportedUntil atomic.Int64
}

func NewTCPClient(ctx context.Context, p PSKCredential, muxOff bool, dial func(context.Context) (net.Conn, error), native ...NativeUDPOptions) *TCPClient {
	ctx, cancel := context.WithCancel(ctx)
	shaping, _ := resolveShaping(nil)
	client := &TCPClient{
		dial: dial, credential: p, ctx: ctx, cancel: cancel,
		muxOff: muxOff, maxLinks: defaultTCPMaxLinks, shaping: shaping,
		dialDone: make(chan struct{}),
	}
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

// SetMaxLinks overrides the per-adjacency TCP link pool limit (1..32, default 8).
func (c *TCPClient) SetMaxLinks(n int) {
	if n > 0 && n <= maxTCPMaxLinks {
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
		if until := c.downstreamUDPUnsupportedUntil.Load(); until > 0 && time.Now().UnixNano() < until {
			return nil, ErrDownstreamUDPUnsupported
		}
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
		canEarlyPacket := packet && c.authority != nil && !c.native.Required && c.authority.currentEpoch() != [16]byte{}
		if !packet || canEarlyPacket {
			request = &r
		}
		link, earlyFlow, err := c.getLink(ctx, request, packet, preferUOT)
		if err != nil {
			return nil, err
		}
		if earlyFlow != nil {
			if packet {
				earlyFlow.quicMode = c.getQuicMode()
				wait, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				select {
				case ok := <-earlyFlow.openResult:
					if ok {
						return earlyFlow, nil
					}
					link.mu.Lock()
					code := earlyFlow.openErrCode
					link.mu.Unlock()
					_ = earlyFlow.Close()
					if code == openErrUDPUnsupported {
						c.downstreamUDPUnsupportedUntil.Store(time.Now().Add(downstreamUDPUnsupportedCooldown).UnixNano())
						return nil, ErrDownstreamUDPUnsupported
					}
					return nil, errors.New("OProto UoT open rejected")
				case <-link.closeCh:
					_ = earlyFlow.Close()
					return nil, net.ErrClosed
				case <-wait.Done():
					_ = earlyFlow.Close()
					return nil, wait.Err()
				}
			}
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
					if isolated, _, isoErr := c.getLink(ctx, nil, false, true); isoErr == nil && isolated != nil {
						uotLink = isolated
					}
				}
				flow, err = uotLink.openPacket(ctx, r, false, false)
			}
			if errors.Is(err, ErrDownstreamUDPUnsupported) {
				c.downstreamUDPUnsupportedUntil.Store(time.Now().Add(downstreamUDPUnsupportedCooldown).UnixNano())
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

func (c *TCPClient) notifyDialDoneLocked() {
	close(c.dialDone)
	c.dialDone = make(chan struct{})
}

func (c *TCPClient) getLink(ctx context.Context, request *Request, earlyPacket bool, preferUOT bool) (*TCPLink, *TCPFlow, error) {
	for {
		c.mu.Lock()
		if err := c.ctx.Err(); err != nil {
			c.mu.Unlock()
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

		totalSlots := len(c.links) + c.dialing
		maxLinks := c.maxLinks
		shapingCfg := c.shaping

		if preferUOT {
			if dedicatedUOT != nil {
				c.mu.Unlock()
				return dedicatedUOT, nil, nil
			}
			if selected != nil && !bestHasStreams {
				if len(c.links) > 1 {
					selected.mu.Lock()
					selected.uotDedicated = true
					selected.mu.Unlock()
				}
				c.mu.Unlock()
				return selected, nil, nil
			}
			if c.muxOff || maxLinks < 2 || totalSlots >= maxLinks {
				if fallbackAny != nil {
					c.mu.Unlock()
					return fallbackAny, nil, nil
				}
				if c.dialing > 0 {
					waitCh := c.dialDone
					c.mu.Unlock()
					select {
					case <-waitCh:
						continue
					case <-ctx.Done():
						return nil, nil, ctx.Err()
					case <-c.ctx.Done():
						return nil, nil, c.ctx.Err()
					}
				}
			}
		} else {
			avoidUOTOverlap := request != nil && !earlyPacket && bestHasUOT && !c.muxOff && totalSlots < maxLinks
			if selected != nil && !avoidUOTOverlap && (request == nil || earlyPacket || c.muxOff || bestLoad < 2 || totalSlots >= maxLinks) {
				c.mu.Unlock()
				return selected, nil, nil
			}
			if totalSlots >= maxLinks {
				if selected != nil {
					c.mu.Unlock()
					return selected, nil, nil
				}
				if fallbackAny != nil {
					c.mu.Unlock()
					return fallbackAny, nil, nil
				}
				if c.dialing > 0 {
					waitCh := c.dialDone
					c.mu.Unlock()
					select {
					case <-waitCh:
						continue
					case <-ctx.Done():
						return nil, nil, ctx.Err()
					case <-c.ctx.Done():
						return nil, nil, c.ctx.Err()
					}
				}
				c.mu.Unlock()
				return nil, nil, errors.New("OProto TCP link pool capacity exhausted")
			}
			// Coalesce cold non-pipelined opens (e.g. concurrent UDP opens) onto an already-dialing first link.
			if len(c.links) == 0 && c.dialing > 0 && request == nil {
				waitCh := c.dialDone
				c.mu.Unlock()
				select {
				case <-waitCh:
					continue
				case <-ctx.Done():
					return nil, nil, ctx.Err()
				case <-c.ctx.Done():
					return nil, nil, c.ctx.Err()
				}
			}
		}

		// Reserve a dial slot and release c.mu BEFORE any network dial or handshake I/O!
		c.dialing++
		c.mu.Unlock()

		link, flow, err := c.dialNewLink(ctx, request, earlyPacket, preferUOT, shapingCfg, maxLinks)

		c.mu.Lock()
		c.dialing--
		if err == nil {
			if c.ctx.Err() != nil {
				c.notifyDialDoneLocked()
				c.mu.Unlock()
				_ = link.Close()
				return nil, nil, c.ctx.Err()
			}
			c.links = append(c.links, link)
		}
		c.notifyDialDoneLocked()
		c.mu.Unlock()
		return link, flow, err
	}
}

func (c *TCPClient) dialNewLink(ctx context.Context, request *Request, earlyPacket bool, preferUOT bool, shapingCfg resolvedShaping, maxLinks int) (*TCPLink, *TCPFlow, error) {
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
	shaper := newTrafficShaper(shapingCfg)
	var link *TCPLink
	var flow *TCPFlow
	var epoch [16]byte
	if c.authority != nil && request != nil {
		epoch = c.authority.currentEpoch()
	}
	if epoch == [16]byte{} {
		var pipelineReq *Request
		if !earlyPacket {
			pipelineReq = request
		}
		link, err = openTCPLink(c.ctx, socket, c.credential, hub, expected, c.muxOff, pipelineReq, shaper)
		if err == nil && pipelineReq != nil {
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
		if earlyPacket {
			useNative := hub != nil && !preferUOT
			early, err = makeEarlyPacketOpen(*request, useNative, useNative, hub != nil)
		} else {
			early, err = makeEarlyOpen(*request, nil, hub != nil)
		}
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
	if preferUOT && !c.muxOff && maxLinks >= 2 {
		link.mu.Lock()
		link.uotDedicated = true
		link.mu.Unlock()
	}
	return link, flow, nil
}

// CloseIdleConnections closes all pooled TCP links that currently have zero active flows.
func (c *TCPClient) CloseIdleConnections() {
	var idle []*TCPLink
	c.mu.Lock()
	kept := c.links[:0]
	for _, link := range c.links {
		link.mu.Lock()
		closed := link.closed
		empty := !link.hasLiveFlowsLocked()
		link.mu.Unlock()
		if closed {
			continue
		}
		if empty {
			idle = append(idle, link)
			continue
		}
		kept = append(kept, link)
	}
	clear(c.links[len(kept):])
	c.links = kept
	c.mu.Unlock()
	for _, link := range idle {
		_ = link.Close()
	}
}

// Reset marks all active links draining and closes idle links (e.g. on network interface change).
func (c *TCPClient) Reset() {
	c.downstreamUDPUnsupportedUntil.Store(0)
	var toDrain []*TCPLink
	c.mu.Lock()
	toDrain = append(toDrain, c.links...)
	c.links = nil
	c.mu.Unlock()
	for _, link := range toDrain {
		link.mu.Lock()
		empty := !link.hasLiveFlowsLocked()
		link.draining = true
		link.signalLocked()
		link.mu.Unlock()
		if empty {
			_ = link.Close()
		} else {
			go func(l *TCPLink) { _ = l.Drain(gracefulDrainTimeout) }(link)
		}
	}
}

// Snapshot returns live pool, UDP transport health, MTU, and shaping statistics.
func (c *TCPClient) Snapshot() OutboundSnapshot {
	c.mu.Lock()
	links := append([]*TCPLink(nil), c.links...)
	snap := OutboundSnapshot{
		Transport:                "tcp",
		ActiveTransport:          "tcp",
		QuicMode:                 c.quicMode,
		MaxLinks:                 c.maxLinks,
		DialingLinks:             c.dialing,
		DownstreamUDPUnsupported: time.Now().UnixNano() < c.downstreamUDPUnsupportedUntil.Load(),
	}
	if c.native.Dial == nil {
		snap.UDPMode = "uot"
		snap.NativeUDPState = "off"
	} else if c.native.Required {
		snap.UDPMode = "native"
	} else {
		snap.UDPMode = "auto"
	}
	c.mu.Unlock()

	if snap.QuicMode == "" {
		snap.QuicMode = QuicModeAllow
	}
	for _, link := range links {
		link.mu.Lock()
		if link.closed {
			link.mu.Unlock()
			continue
		}
		snap.ActiveLinks++
		if link.draining {
			snap.DrainingLinks++
		}
		for _, f := range link.flows {
			if !f.aborted && !f.localFinal && !f.remoteFinal {
				snap.ActiveFlows++
				if f.packet {
					snap.ActiveUDPFlows++
				}
			}
		}
		udp := link.nativeUDP
		link.mu.Unlock()

		st := link.Stats()
		snap.Stats.PayloadBytesSent += st.PayloadBytesSent
		snap.Stats.WireBytesSent += st.WireBytesSent
		snap.Stats.PaddingBytesSent += st.PaddingBytesSent
		snap.Stats.RecordsSent += st.RecordsSent
		snap.Stats.ShapedRecords += st.ShapedRecords

		if udp != nil {
			udp.mu.Lock()
			state := udp.health
			lim := udp.limitLocked()
			udp.mu.Unlock()
			if lim > snap.NativeUDPMTU {
				snap.NativeUDPMTU = lim
			}
			switch state {
			case udpHealthReady:
				snap.NativeUDPState = "ready"
			case udpHealthProbing:
				if snap.NativeUDPState != "ready" {
					snap.NativeUDPState = "probing"
				}
			case udpHealthDegraded:
				if snap.NativeUDPState != "ready" && snap.NativeUDPState != "probing" {
					snap.NativeUDPState = "degraded"
				}
			}
		}
	}
	if snap.NativeUDPState == "" && c.native.Dial != nil {
		snap.NativeUDPState = "idle"
	}
	return snap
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

type trackedInboundLink struct {
	handle [8]byte
	key    [16]byte
}

// TCPPeerStore holds a live thread-safe OProto TCP peer table supporting hot-reload
// (runtime_users) with zero disruption to surviving peers and instant eviction of
// removed or rotated credentials.
type TCPPeerStore struct {
	mu    sync.RWMutex
	peers map[[8]byte]TCPPeer
	links map[*TCPLink]trackedInboundLink
}

func NewTCPPeerStore(initial map[[8]byte]TCPPeer) *TCPPeerStore {
	copied := make(map[[8]byte]TCPPeer, len(initial))
	for k, v := range initial {
		copied[k] = v
	}
	return &TCPPeerStore{
		peers: copied,
		links: make(map[*TCPLink]trackedInboundLink),
	}
}

func (s *TCPPeerStore) Match(salt, tag []byte) (PSKCredential, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, peer := range s.peers {
		if matchPeerCredential(peer.Credential, salt, tag) {
			return peer.Credential, true
		}
	}
	return PSKCredential{}, false
}

func (s *TCPPeerStore) Authorize(handle [8]byte, r Request, isDatagram bool) (string, bool) {
	s.mu.RLock()
	peer, ok := s.peers[handle]
	s.mu.RUnlock()
	if !ok {
		return "", false
	}
	return peer.authorize(r, isDatagram)
}

func (s *TCPPeerStore) Handles() [][8]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([][8]byte, 0, len(s.peers))
	for h := range s.peers {
		out = append(out, h)
	}
	return out
}

func (s *TCPPeerStore) Replace(next map[[8]byte]TCPPeer) {
	copied := make(map[[8]byte]TCPPeer, len(next))
	for k, v := range next {
		copied[k] = v
	}
	var revoke []*TCPLink
	s.mu.Lock()
	s.peers = copied
	for link, info := range s.links {
		peer, ok := copied[info.handle]
		if !ok || peer.Credential.Key != info.key {
			revoke = append(revoke, link)
		}
	}
	s.mu.Unlock()
	for _, link := range revoke {
		_ = link.Close()
	}
}

func (s *TCPPeerStore) registerLink(handle [8]byte, key [16]byte, l *TCPLink) {
	s.mu.Lock()
	s.links[l] = trackedInboundLink{handle: handle, key: key}
	s.mu.Unlock()
}

func (s *TCPPeerStore) unregisterLink(l *TCPLink) {
	s.mu.Lock()
	delete(s.links, l)
	s.mu.Unlock()
}

func (s *TCPPeerStore) DrainAll(grace time.Duration) {
	s.mu.RLock()
	active := make([]*TCPLink, 0, len(s.links))
	for l := range s.links {
		active = append(active, l)
	}
	s.mu.RUnlock()
	var wg sync.WaitGroup
	for _, l := range active {
		wg.Add(1)
		go func(link *TCPLink) {
			defer wg.Done()
			_ = link.Drain(grace)
		}(l)
	}
	wg.Wait()
}

func (s *TCPPeerStore) Snapshot() InboundSnapshot {
	s.mu.RLock()
	peerCount := len(s.peers)
	links := make([]*TCPLink, 0, len(s.links))
	for l := range s.links {
		links = append(links, l)
	}
	s.mu.RUnlock()
	activeLinks := 0
	activeFlows := 0
	for _, l := range links {
		l.mu.Lock()
		if !l.closed {
			activeLinks++
			activeFlows += len(l.flows)
		}
		l.mu.Unlock()
	}
	return InboundSnapshot{
		Transport:   "tcp",
		PeerCount:   peerCount,
		ActiveLinks: activeLinks,
		ActiveFlows: activeFlows,
	}
}

type TCPServerOptions struct {
	Authority *ManagedAuthority
	Hub       *NativeUDPHub
	Shaping   *ShapingConfig
	PeerStore *TCPPeerStore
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
	store := opts.PeerStore
	if store == nil {
		store = NewTCPPeerStore(peers)
	}
	ctx, cancel := context.WithCancel(ctx)
	var links sync.WaitGroup
	defer func() {
		cancel()
		store.DrainAll(gracefulDrainTimeout)
		links.Wait()
	}()
	if opts.Authority != nil {
		opts.Authority.StartReceiver(ctx, store.Handles())
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	mem := currentTCPMemoryLimits()
	slots := make(chan struct{}, mem.maxServerLinks)
	pendingAuth := make(chan struct{}, mem.maxPendingAuth)
	for {
		c, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			links.Go(func() {
				defer func() { <-slots }()
				shaper := newTrafficShaper(resolvedShaping)
				if opts.Hub != nil {
					_ = serveTCPLinkWithAuthGate(ctx, c, store, handler, opts.Authority, shaper, pendingAuth, opts.Hub)
				} else {
					_ = serveTCPLinkWithAuthGate(ctx, c, store, handler, opts.Authority, shaper, pendingAuth)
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
