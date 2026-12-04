// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	protocol "github.com/OboardProject/oboard-agent/kernel/oboard-sb/OProto"
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/boxnet/common/dialer"
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/boxnet/common/listener"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

const Type = "oproto"

type hopLimitKey struct{}

type InboundOptions struct {
	Managed   *protocol.ManagedConfig  `json:"managed,omitempty"`
	Shaping   *protocol.ShapingConfig  `json:"shaping,omitempty"`
	NativeUDP bool                     `json:"native_udp,omitempty"`
	Transport string                   `json:"transport,omitempty"`
	TCPPeers  []protocol.TCPPeerConfig `json:"tcp_peers,omitempty"`
	option.ListenOptions
	TLS   protocol.TLSFiles `json:"tls"`
	Peers []protocol.Policy `json:"peers"`
}

type OutboundOptions struct {
	Managed             *protocol.ManagedConfig                `json:"managed,omitempty"`
	Shaping             *protocol.ShapingConfig                `json:"shaping,omitempty"`
	MaxLinks            int                                    `json:"max_links,omitempty"`
	UDPMode             string                                 `json:"udp,omitempty"`
	UDPPort             uint16                                 `json:"udp_port,omitempty"`
	QuicMode            string                                 `json:"quic_mode,omitempty"`
	ShareURI            string                                 `json:"share_uri,omitempty"`
	CertificateProfiles map[string]protocol.CertificateProfile `json:"certificate_profiles,omitempty"`
	Transport           string                                 `json:"transport,omitempty"`
	Credential          string                                 `json:"credential,omitempty"`
	Mux                 string                                 `json:"mux,omitempty"`
	option.DialerOptions
	option.ServerOptions
	TLS        protocol.TLSFiles `json:"tls"`
	ServerName string            `json:"server_name"`
	Route      uint64            `json:"route_id"`
	Grant      uint64            `json:"grant_ref"`
}

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[InboundOptions](registry, Type, newInbound)
	inbound.Register[option.DirectInboundOptions](registry, "oproto-entry", func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o option.DirectInboundOptions) (adapter.Inbound, error) {
		if o.Listen == nil || o.Listen.Build(netip.Addr{}) != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || o.ListenPort == 0 || o.Detour != "" {
			return nil, errors.New("OProto entry requires an IPv4 loopback listener without inbound detour")
		}
		return direct.NewInbound(ctx, router, logger, tag, o)
	})
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, Type, newOutbound)
}

type in struct {
	authority *protocol.ManagedAuthority
	shaping   *protocol.ShapingConfig
	nativeUDP bool
	tcpPeers  map[[8]byte]protocol.TCPPeer
	inbound.Adapter
	ctx      context.Context
	cancel   context.CancelFunc
	router   adapter.Router
	logger   log.ContextLogger
	listener *listener.Listener
	server   *protocol.Server
	detour   string
	mu       sync.Mutex
	done     chan struct{}
	closed   bool
}

func newInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o InboundOptions) (adapter.Inbound, error) {
	if o.ListenPort == 0 {
		return nil, errors.New("OProto requires listen_port")
	}
	if o.Transport == "tcp" {
		if err := protocol.ValidateShapingConfig(o.Shaping); err != nil {
			return nil, err
		}
		authority, err := protocol.NewManagedAuthority(o.Managed)
		if err != nil {
			return nil, err
		}
		peers, err := protocol.ParseTCPPeers(o.TCPPeers)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithCancel(ctx)
		return &in{
			authority: authority,
			shaping:   o.Shaping,
			Adapter:   inbound.NewAdapter(Type, tag),
			ctx:       ctx,
			cancel:    cancel,
			router:    router,
			logger:    logger,
			tcpPeers:  peers,
			nativeUDP: o.NativeUDP,
			detour:    o.Detour,
			listener:  listener.New(listener.Options{Context: ctx, Logger: logger, Network: []string{N.NetworkTCP}, Listen: o.ListenOptions}),
		}, nil
	}
	if o.Transport == "auto" {
		if o.NativeUDP {
			return nil, errors.New("OProto transport=auto uses QUIC on UDP and TCP+UoT on TCP; do not set native_udp")
		}
		if err := protocol.ValidateShapingConfig(o.Shaping); err != nil {
			return nil, err
		}
		authority, err := protocol.NewManagedAuthority(o.Managed)
		if err != nil {
			return nil, err
		}
		peers, err := protocol.ParseTCPPeers(o.TCPPeers)
		if err != nil {
			return nil, err
		}
		tlsConfig, err := o.TLS.Load("")
		if err != nil {
			return nil, err
		}
		server, err := protocol.NewServer(tlsConfig, o.Peers, func(ctx context.Context, f *protocol.DatagramFlow, r protocol.Request) {
			metadata := adapter.InboundContext{
				Inbound: tag, InboundType: Type, InboundDetour: o.Detour,
				User: r.RouteTag, Destination: M.ParseSocksaddr(r.Target),
			}
			router.RoutePacketConnectionEx(context.WithValue(ctx, hopLimitKey{}, r.HopLimit), &packetAdapter{packetFlow: f, PacketConn: bufio.NewPacketConn(f)}, metadata, func(error) { _ = f.Close() })
		})
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithCancel(ctx)
		return &in{
			authority: authority,
			shaping:   o.Shaping,
			Adapter:   inbound.NewAdapter(Type, tag),
			ctx:       ctx,
			cancel:    cancel,
			router:    router,
			logger:    logger,
			tcpPeers:  peers,
			server:    server,
			detour:    o.Detour,
			listener:  listener.New(listener.Options{Context: ctx, Logger: logger, Network: []string{N.NetworkTCP, N.NetworkUDP}, Listen: o.ListenOptions}),
		}, nil
	}
	if o.Managed != nil || o.Shaping != nil || o.Transport != "" && o.Transport != "quic" {
		return nil, errors.New("unsupported OProto transport")
	}
	tlsConfig, err := o.TLS.Load("")
	if err != nil {
		return nil, err
	}
	server, err := protocol.NewServer(tlsConfig, o.Peers, func(ctx context.Context, f *protocol.DatagramFlow, r protocol.Request) {
		metadata := adapter.InboundContext{
			Inbound: tag, InboundType: Type, InboundDetour: o.Detour,
			User: r.RouteTag, Destination: M.ParseSocksaddr(r.Target),
		}
		router.RoutePacketConnectionEx(context.WithValue(ctx, hopLimitKey{}, r.HopLimit), &packetAdapter{packetFlow: f, PacketConn: bufio.NewPacketConn(f)}, metadata, func(error) { _ = f.Close() })
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &in{Adapter: inbound.NewAdapter(Type, tag), ctx: ctx, cancel: cancel, router: router, logger: logger, server: server, detour: o.Detour,
		listener: listener.New(listener.Options{Context: ctx, Logger: logger, Network: []string{N.NetworkUDP}, Listen: o.ListenOptions})}, nil
}

func (h *in) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return net.ErrClosed
	}
	if h.done != nil {
		return nil
	}
	if h.tcpPeers != nil && h.server != nil {
		tcpSocket, err := h.listener.ListenTCP()
		if err != nil {
			return err
		}
		udpSocket, err := h.listener.ListenUDP()
		if err != nil {
			_ = h.listener.Close()
			return err
		}
		quicListener, err := h.server.Listen(udpSocket)
		if err != nil {
			_ = h.listener.Close()
			return err
		}
		h.done = make(chan struct{})
		go func() {
			defer close(h.done)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				err := protocol.ServeTCPWithOptions(h.ctx, tcpSocket, h.tcpPeers, func(ctx context.Context, s *protocol.TCPFlow, r protocol.Request) {
					metadata := adapter.InboundContext{
						Inbound: h.Tag(), InboundType: Type, InboundDetour: h.detour,
						User:   r.RouteTag,
						Source: M.SocksaddrFromNet(s.RemoteAddr()), Destination: M.ParseSocksaddr(r.Target),
					}
					ctx = context.WithValue(ctx, hopLimitKey{}, r.HopLimit)
					if s.IsDatagram() {
						h.router.RoutePacketConnectionEx(ctx, &packetAdapter{packetFlow: s, PacketConn: bufio.NewPacketConn(s)}, metadata, func(error) { _ = s.Close() })
					} else {
						h.router.RouteConnectionEx(ctx, s, metadata, func(error) { _ = s.Close() })
					}
				}, protocol.TCPServerOptions{Authority: h.authority, Shaping: h.shaping})
				if h.ctx.Err() == nil {
					h.logger.Error("OProto auto TCP fallback listener stopped: ", err)
				}
			}()
			go func() {
				defer wg.Done()
				err := h.server.Serve(h.ctx, quicListener, func(ctx context.Context, s *protocol.Stream, r protocol.Request) {
					h.router.RouteConnectionEx(context.WithValue(ctx, hopLimitKey{}, r.HopLimit), s, adapter.InboundContext{
						Inbound: h.Tag(), InboundType: Type, InboundDetour: h.detour,
						User:   r.RouteTag,
						Source: M.SocksaddrFromNet(s.RemoteAddr()), Destination: M.ParseSocksaddr(r.Target),
					}, func(error) { _ = s.Close() })
				})
				if h.ctx.Err() == nil {
					h.logger.Error("OProto auto QUIC listener stopped: ", err)
				}
			}()
			wg.Wait()
		}()
		scope.Add(h.Close)
		return nil
	}
	if h.tcpPeers != nil {
		socket, err := h.listener.ListenTCP()
		if err != nil {
			return err
		}
		var hub *protocol.NativeUDPHub
		if h.nativeUDP {
			packet, err := h.listener.ListenUDP()
			if err != nil {
				_ = h.listener.Close()
				return err
			}
			hub = protocol.NewNativeUDPHub(packet)
		}
		h.done = make(chan struct{})
		go func() {
			defer close(h.done)
			if hub != nil {
				defer hub.Close()
			}
			err := protocol.ServeTCPWithOptions(h.ctx, socket, h.tcpPeers, func(ctx context.Context, s *protocol.TCPFlow, r protocol.Request) {
				metadata := adapter.InboundContext{
					Inbound: h.Tag(), InboundType: Type, InboundDetour: h.detour,
					User:   r.RouteTag,
					Source: M.SocksaddrFromNet(s.RemoteAddr()), Destination: M.ParseSocksaddr(r.Target),
				}
				ctx = context.WithValue(ctx, hopLimitKey{}, r.HopLimit)
				if s.IsDatagram() {
					h.router.RoutePacketConnectionEx(ctx, &packetAdapter{packetFlow: s, PacketConn: bufio.NewPacketConn(s)}, metadata, func(error) { _ = s.Close() })
				} else {
					h.router.RouteConnectionEx(ctx, s, metadata, func(error) { _ = s.Close() })
				}
			}, protocol.TCPServerOptions{Authority: h.authority, Hub: hub, Shaping: h.shaping})
			if h.ctx.Err() == nil {
				h.logger.Error("OProto native TCP listener stopped: ", err)
			}
		}()
		scope.Add(h.Close)
		return nil
	}
	socket, err := h.listener.ListenUDP()
	if err != nil {
		return err
	}
	quicListener, err := h.server.Listen(socket)
	if err != nil {
		_ = h.listener.Close()
		return err
	}
	h.done = make(chan struct{})
	go func() {
		defer close(h.done)
		err := h.server.Serve(h.ctx, quicListener, func(ctx context.Context, s *protocol.Stream, r protocol.Request) {
			h.router.RouteConnectionEx(context.WithValue(ctx, hopLimitKey{}, r.HopLimit), s, adapter.InboundContext{
				Inbound: h.Tag(), InboundType: Type, InboundDetour: h.detour,
				User:   r.RouteTag,
				Source: M.SocksaddrFromNet(s.RemoteAddr()), Destination: M.ParseSocksaddr(r.Target),
			}, func(error) { _ = s.Close() })
		})
		if h.ctx.Err() == nil {
			h.logger.Error("OProto listener stopped: ", err)
		}
	}()
	scope.Add(h.Close)
	return nil
}

func (h *in) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	h.cancel()
	err := h.listener.Close()
	if h.done != nil {
		<-h.done
	}
	return err
}

type out struct {
	udpDisabled bool
	quicMode    string
	tcp         *protocol.TCPClient
	dual        *protocol.DualClient
	outbound.Adapter
	client       *protocol.Client
	route, grant uint64
}

func newOutbound(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, o OutboundOptions) (adapter.Outbound, error) {
	var imported *tls.Config
	var udpDisabled bool
	if o.ShareURI != "" {
		if o.Managed != nil || o.Server != "" || o.ServerPort != 0 || o.Transport != "" || o.Credential != "" || o.Mux != "" || o.ServerName != "" || o.TLS != (protocol.TLSFiles{}) || o.Route != 0 || o.Grant != 0 || o.UDPMode != "" || o.UDPPort != 0 {
			return nil, errors.New("OProto share_uri cannot be combined with another connection configuration")
		}
		profile, err := protocol.ParseShareURI(o.ShareURI)
		if err != nil {
			return nil, err
		}
		host, portText, err := net.SplitHostPort(profile.Server)
		if err != nil {
			return nil, protocol.ErrShareURI
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil {
			return nil, protocol.ErrShareURI
		}
		o.Server, o.ServerPort, o.Transport, o.Mux = host, uint16(port), profile.Transport, profile.Mux
		o.Route, o.Grant = profile.Credential.Route, profile.Credential.Grant
		o.UDPMode, o.UDPPort = profile.UDP, profile.UDPPort
		switch profile.Method {
		case protocol.MTLSMethod:
			imported, err = profile.ResolveCertificate(o.CertificateProfiles)
			if err != nil {
				return nil, err
			}
		case protocol.PSKMethod:
			o.Credential = protocol.EncodePSKCredential(profile.Credential)
		}
	}
	udpDisabled = o.UDPMode == "off"
	networks := []string{N.NetworkTCP}
	if !udpDisabled {
		networks = append(networks, N.NetworkUDP)
	}
	if o.Server == "" || o.ServerPort == 0 {
		return nil, errors.New("OProto requires server and port")
	}
	d, err := dialer.New(ctx, o.DialerOptions, o.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	if err := protocol.ValidateQuicMode(o.QuicMode); err != nil {
		return nil, err
	}
	if o.Transport == "tcp" {
		p, err := protocol.ParsePSKCredential(o.Credential)
		if err != nil {
			return nil, err
		}
		if o.Route != 0 && o.Route != p.Route || o.Grant != 0 && o.Grant != p.Grant {
			return nil, errors.New("OProto PSK route or grant mismatch")
		}
		if o.Mux != "" && o.Mux != "off" && o.Mux != "on" && o.Mux != "auto" {
			return nil, errors.New("invalid OProto mux mode")
		}
		var udp protocol.NativeUDPOptions
		switch o.UDPMode {
		case "", "off", "uot":
			if o.UDPPort != 0 {
				return nil, errors.New("OProto UDP port requires auto or native UDP")
			}
		case "auto", "native":
			udp.Required = o.UDPMode == "native"
			target := o.ServerOptions.Build()
			if o.UDPPort != 0 {
				target.Port = o.UDPPort
			}
			udp.Dial = func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, N.NetworkUDP, target) }
		default:
			return nil, errors.New("invalid OProto native TCP UDP mode")
		}
		authority, err := protocol.NewManagedAuthority(o.Managed)
		if err != nil {
			return nil, err
		}
		client := protocol.NewTCPClient(ctx, p, o.Mux == "off", func(ctx context.Context) (net.Conn, error) {
			return d.DialContext(ctx, N.NetworkTCP, o.ServerOptions.Build())
		}, udp)
		if err := client.SetShaping(o.Shaping); err != nil {
			_ = client.Close()
			return nil, err
		}
		if err := client.SetQuicMode(o.QuicMode); err != nil {
			_ = client.Close()
			return nil, err
		}
		if o.MaxLinks > 0 {
			client.SetMaxLinks(o.MaxLinks)
		}
		client.SetManagedAuthority(authority)
		return &out{Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, networks, o.DialerOptions), tcp: client, udpDisabled: udpDisabled, quicMode: o.QuicMode, route: p.Route, grant: p.Grant}, nil
	}
	if o.Transport == "auto" {
		p, err := protocol.ParsePSKCredential(o.Credential)
		if err != nil {
			return nil, err
		}
		if o.Route != 0 && o.Route != p.Route || o.Grant != 0 && o.Grant != p.Grant {
			return nil, errors.New("OProto PSK route or grant mismatch")
		}
		if o.Mux != "" && o.Mux != "off" && o.Mux != "on" && o.Mux != "auto" {
			return nil, errors.New("invalid OProto mux mode")
		}
		tlsConfig := imported
		if tlsConfig == nil {
			tlsConfig, err = o.TLS.Load(o.ServerName)
			if err != nil {
				return nil, err
			}
		}
		udpTarget := o.ServerOptions.Build()
		if o.UDPPort != 0 {
			udpTarget.Port = o.UDPPort
		}
		quicClient, err := protocol.NewClient(tlsConfig, func(ctx context.Context) (net.Conn, error) {
			return d.DialContext(ctx, N.NetworkUDP, udpTarget)
		}, protocol.ClientOptions{MuxOff: o.Mux == "off", DisableDatagrams: udpDisabled, HandshakeTimeout: 2 * time.Second})
		if err != nil {
			return nil, err
		}
		authority, err := protocol.NewManagedAuthority(o.Managed)
		if err != nil {
			_ = quicClient.Close()
			return nil, err
		}
		tcpClient := protocol.NewTCPClient(ctx, p, o.Mux == "off", func(ctx context.Context) (net.Conn, error) {
			return d.DialContext(ctx, N.NetworkTCP, o.ServerOptions.Build())
		})
		if err := tcpClient.SetShaping(o.Shaping); err != nil {
			_ = quicClient.Close()
			_ = tcpClient.Close()
			return nil, err
		}
		if o.MaxLinks > 0 {
			tcpClient.SetMaxLinks(o.MaxLinks)
		}
		tcpClient.SetManagedAuthority(authority)
		dual, err := protocol.NewDualClient(quicClient, tcpClient)
		if err != nil {
			_ = quicClient.Close()
			_ = tcpClient.Close()
			return nil, err
		}
		if err := dual.SetQuicMode(o.QuicMode); err != nil {
			_ = dual.Close()
			return nil, err
		}
		return &out{Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, networks, o.DialerOptions), dual: dual, udpDisabled: udpDisabled, quicMode: o.QuicMode, route: p.Route, grant: p.Grant}, nil
	}
	if o.Managed != nil || o.Shaping != nil || o.Transport != "" && o.Transport != "quic" {
		return nil, errors.New("unsupported OProto transport")
	}
	if o.Route == 0 || o.Grant == 0 {
		return nil, errors.New("OProto requires route_id and grant_ref")
	}
	tlsConfig := imported
	if tlsConfig == nil {
		tlsConfig, err = o.TLS.Load(o.ServerName)
		if err != nil {
			return nil, err
		}
	}
	client, err := protocol.NewClient(tlsConfig, func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, N.NetworkUDP, o.ServerOptions.Build())
	}, protocol.ClientOptions{MuxOff: o.Mux == "off", DisableDatagrams: udpDisabled})
	if err != nil {
		return nil, err
	}
	return &out{Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, networks, o.DialerOptions), client: client, udpDisabled: udpDisabled, quicMode: o.QuicMode, route: o.Route, grant: o.Grant}, nil
}

func (h *out) request(ctx context.Context, destination M.Socksaddr) (protocol.Request, error) {
	hops := byte(8)
	if remaining, ok := ctx.Value(hopLimitKey{}).(byte); ok {
		if remaining <= 1 {
			return protocol.Request{}, errors.New("OProto hop limit exhausted")
		}
		hops = remaining - 1
	}
	return protocol.Request{Route: h.route, Grant: h.grant, HopLimit: hops, Target: destination.String()}, nil
}

func (h *out) openPacketFlow(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.quicMode == protocol.QuicModeReject && destination.Port == 443 {
		return nil, errors.New("OProto QUIC over UDP/443 rejected by policy")
	}
	r, err := h.request(ctx, destination)
	if err != nil {
		return nil, err
	}
	if h.dual != nil {
		return h.dual.OpenPacket(ctx, r)
	}
	if h.tcp != nil {
		return h.tcp.OpenPacket(ctx, r)
	}
	return h.client.OpenDatagram(ctx, r)
}

func (h *out) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	r, err := h.request(ctx, destination)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		if h.dual != nil {
			return h.dual.Open(ctx, r)
		}
		if h.tcp != nil {
			return h.tcp.Open(ctx, r)
		}
		return h.client.Open(ctx, r)
	case N.NetworkUDP:
		if h.udpDisabled {
			return nil, net.UnknownNetworkError(network)
		}
		if h.quicMode == protocol.QuicModeReject && destination.Port == 443 {
			return nil, errors.New("OProto QUIC over UDP/443 rejected by policy")
		}
		if h.dual != nil {
			return h.dual.OpenPacket(ctx, r)
		}
		if h.tcp != nil {
			return h.tcp.OpenPacket(ctx, r)
		}
		return h.client.OpenDatagram(ctx, r)
	default:
		return nil, net.UnknownNetworkError(network)
	}
}

func (h *out) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.udpDisabled {
		return nil, net.UnknownNetworkError(N.NetworkUDP)
	}
	// When an explicit destination is provided, open it eagerly so handshake/authorization
	// errors fail immediately and single-target UDP retains direct zero-overhead forwarding.
	if destination.IsValid() && destination.Port > 0 {
		initial, err := h.openPacketFlow(ctx, destination)
		if err != nil {
			return nil, err
		}
		canonical, err := protocol.CanonicalTarget(destination.String())
		if err != nil {
			_ = initial.Close()
			return nil, err
		}
		return newMultiPacketConn(ctx, h, initial, canonical), nil
	}
	return newMultiPacketConn(ctx, h, nil, ""), nil
}

type receivedUDPPacket struct {
	payload []byte
	addr    net.Addr
}

type subPacketEntry struct {
	conn     net.PacketConn
	lastUsed time.Time
}

// multiPacketConn preserves direct single-flow performance when all packets go to the initial
// destination, and transparently multiplexes per-destination OProto Datagram flows over the
// same Mux link whenever a UDP association sends to additional targets.
type multiPacketConn struct {
	parentCtx          context.Context
	out                *out
	mu                 sync.Mutex
	closed             bool
	multiplexed        bool
	directReaderActive bool
	needInitialPump    bool
	initialConn        net.PacketConn
	initialKey         string
	flows              map[string]*subPacketEntry
	incoming           chan receivedUDPPacket
	done               chan struct{}
	readDeadline       pipe.Deadline
	writeDead          pipe.Deadline
	userReadDeadline   time.Time
}

func newMultiPacketConn(ctx context.Context, o *out, initial net.PacketConn, initialKey string) *multiPacketConn {
	m := &multiPacketConn{
		parentCtx:    ctx,
		out:          o,
		initialConn:  initial,
		initialKey:   initialKey,
		done:         make(chan struct{}),
		readDeadline: pipe.MakeDeadline(),
		writeDead:    pipe.MakeDeadline(),
	}
	if initial == nil {
		m.multiplexed = true
		m.flows = make(map[string]*subPacketEntry)
		m.incoming = make(chan receivedUDPPacket, 128)
		go m.reapIdle()
	}
	return m
}

// Upstream exposes the initial underlying OProto flow to sing-box/OProto handshake helpers
// (such as PacketConnHandshakeSuccess MTU limit propagation).
func (m *multiPacketConn) Upstream() any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.initialConn
}

func (m *multiPacketConn) promoteLocked() {
	if m.multiplexed {
		return
	}
	m.multiplexed = true
	m.flows = make(map[string]*subPacketEntry)
	m.incoming = make(chan receivedUDPPacket, 128)
	if m.initialConn != nil {
		m.flows[m.initialKey] = &subPacketEntry{conn: m.initialConn, lastUsed: time.Now()}
		if m.directReaderActive {
			m.needInitialPump = true
			// Interrupt the active direct ReadFrom so it hands off cleanly to pump().
			_ = m.initialConn.SetReadDeadline(time.Now())
		} else {
			_ = m.initialConn.SetReadDeadline(time.Time{})
			go m.pump(m.initialKey, m.initialConn)
		}
	}
	go m.reapIdle()
}

func (m *multiPacketConn) pump(key string, conn net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			m.mu.Lock()
			if cur := m.flows[key]; cur != nil && cur.conn == conn {
				delete(m.flows, key)
			}
			m.mu.Unlock()
			_ = conn.Close()
			return
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		select {
		case m.incoming <- receivedUDPPacket{payload: payload, addr: addr}:
		case <-m.done:
			return
		default:
			// Drop under receive backpressure per UDP datagram semantics.
		}
	}
}

func (m *multiPacketConn) reapIdle() {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-m.done:
			return
		case now := <-tick.C:
			var stale []net.PacketConn
			m.mu.Lock()
			for key, entry := range m.flows {
				if key != m.initialKey && now.Sub(entry.lastUsed) >= 60*time.Second {
					stale = append(stale, entry.conn)
					delete(m.flows, key)
				}
			}
			m.mu.Unlock()
			for _, c := range stale {
				_ = c.Close()
			}
		}
	}
}

func (m *multiPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		if !m.multiplexed && m.initialConn != nil {
			conn := m.initialConn
			m.directReaderActive = true
			m.mu.Unlock()
			n, addr, err := conn.ReadFrom(p)
			m.mu.Lock()
			m.directReaderActive = false
			promoted := m.needInitialPump
			if promoted {
				m.needInitialPump = false
				_ = conn.SetReadDeadline(time.Time{})
				if !m.closed {
					go m.pump(m.initialKey, conn)
				}
			}
			userDeadline := m.userReadDeadline
			m.mu.Unlock()
			if promoted && errors.Is(err, os.ErrDeadlineExceeded) && (userDeadline.IsZero() || time.Now().Before(userDeadline)) {
				continue
			}
			return n, addr, err
		}
		incoming := m.incoming
		m.mu.Unlock()
		select {
		case pkt := <-incoming:
			return copy(p, pkt.payload), pkt.addr, nil
		case <-m.done:
			return 0, nil, net.ErrClosed
		case <-m.readDeadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (m *multiPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		m.mu.Lock()
		conn := m.initialConn
		closed := m.closed
		m.mu.Unlock()
		if closed || conn == nil {
			return 0, net.ErrClosed
		}
		return conn.WriteTo(p, nil)
	}
	canonical, err := protocol.CanonicalTarget(addr.String())
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return 0, net.ErrClosed
	}
	if !m.multiplexed && m.initialConn != nil && canonical == m.initialKey {
		conn := m.initialConn
		m.mu.Unlock()
		return conn.WriteTo(p, addr)
	}
	m.promoteLocked()
	if entry := m.flows[canonical]; entry != nil {
		entry.lastUsed = time.Now()
		conn := entry.conn
		m.mu.Unlock()
		return conn.WriteTo(p, addr)
	}
	if len(m.flows) >= 64 {
		m.mu.Unlock()
		return 0, errors.New("OProto multi-target UDP flow limit reached")
	}
	m.mu.Unlock()

	flow, err := m.out.openPacketFlow(m.parentCtx, M.ParseSocksaddr(canonical))
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = flow.Close()
		return 0, net.ErrClosed
	}
	if existing := m.flows[canonical]; existing != nil {
		existing.lastUsed = time.Now()
		conn := existing.conn
		m.mu.Unlock()
		_ = flow.Close()
		return conn.WriteTo(p, addr)
	}
	m.flows[canonical] = &subPacketEntry{conn: flow, lastUsed: time.Now()}
	go m.pump(canonical, flow)
	m.mu.Unlock()
	return flow.WriteTo(p, addr)
}

func (m *multiPacketConn) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	close(m.done)
	var closers []net.PacketConn
	if m.multiplexed {
		for _, entry := range m.flows {
			closers = append(closers, entry.conn)
		}
		m.flows = nil
	} else if m.initialConn != nil {
		closers = append(closers, m.initialConn)
	}
	m.mu.Unlock()
	var result error
	for _, c := range closers {
		result = errors.Join(result, c.Close())
	}
	return result
}

func (m *multiPacketConn) LocalAddr() net.Addr {
	m.mu.Lock()
	conn := m.initialConn
	m.mu.Unlock()
	if conn != nil {
		return conn.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (m *multiPacketConn) SetDeadline(t time.Time) error {
	_ = m.SetReadDeadline(t)
	return m.SetWriteDeadline(t)
}

func (m *multiPacketConn) SetReadDeadline(t time.Time) error {
	m.readDeadline.Set(t)
	m.mu.Lock()
	m.userReadDeadline = t
	if !m.multiplexed && m.initialConn != nil {
		conn := m.initialConn
		m.mu.Unlock()
		return conn.SetReadDeadline(t)
	}
	m.mu.Unlock()
	return nil
}

func (m *multiPacketConn) SetWriteDeadline(t time.Time) error {
	m.writeDead.Set(t)
	m.mu.Lock()
	if !m.multiplexed && m.initialConn != nil {
		conn := m.initialConn
		m.mu.Unlock()
		return conn.SetWriteDeadline(t)
	}
	m.mu.Unlock()
	return nil
}

type packetFlow interface {
	net.PacketConn
	PacketConnHandshakeSuccess(net.PacketConn) error
	HandshakeFailure(error) error
}
type packetAdapter struct {
	packetFlow
	N.PacketConn
}

func (p *packetAdapter) Close() error                      { return p.packetFlow.Close() }
func (p *packetAdapter) LocalAddr() net.Addr               { return p.packetFlow.LocalAddr() }
func (p *packetAdapter) SetDeadline(t time.Time) error     { return p.packetFlow.SetDeadline(t) }
func (p *packetAdapter) SetReadDeadline(t time.Time) error { return p.packetFlow.SetReadDeadline(t) }
func (p *packetAdapter) SetWriteDeadline(t time.Time) error {
	return p.packetFlow.SetWriteDeadline(t)
}
func (h *out) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		if h.dual != nil {
			h.dual.Start()
		} else if h.tcp != nil {
			h.tcp.Start()
		}
	}
	return nil
}

func (h *out) Close() error {
	if h.dual != nil {
		return h.dual.Close()
	}
	if h.tcp != nil {
		return h.tcp.Close()
	}
	return h.client.Close()
}
