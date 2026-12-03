// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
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
)

const Type = "oproto"

type hopLimitKey struct{}

type InboundOptions struct {
	Managed   *protocol.ManagedConfig  `json:"managed,omitempty"`
	NativeUDP bool                     `json:"native_udp,omitempty"`
	Transport string                   `json:"transport,omitempty"`
	TCPPeers  []protocol.TCPPeerConfig `json:"tcp_peers,omitempty"`
	option.ListenOptions
	TLS   protocol.TLSFiles `json:"tls"`
	Peers []protocol.Policy `json:"peers"`
}

type OutboundOptions struct {
	Managed             *protocol.ManagedConfig                `json:"managed,omitempty"`
	UDPMode             string                                 `json:"udp,omitempty"`
	UDPPort             uint16                                 `json:"udp_port,omitempty"`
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
		for _, peer := range o.TCPPeers {
			if !literalTarget(peer.Target) {
				return nil, errors.New("OProto peer targets must use explicit IP addresses")
			}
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
		return &in{authority: authority, Adapter: inbound.NewAdapter(Type, tag), ctx: ctx, cancel: cancel, router: router, logger: logger, tcpPeers: peers, nativeUDP: o.NativeUDP, detour: o.Detour,
			listener: listener.New(listener.Options{Context: ctx, Logger: logger, Network: []string{N.NetworkTCP}, Listen: o.ListenOptions})}, nil
	}
	if o.Managed != nil || o.Transport != "" && o.Transport != "quic" {
		return nil, errors.New("unsupported OProto transport")
	}
	for _, peer := range o.Peers {
		host, _, err := net.SplitHostPort(peer.Target)
		ip, ipErr := netip.ParseAddr(host)
		if err != nil || ipErr != nil || ip.Zone() != "" {
			return nil, errors.New("OProto peer targets must use explicit IP addresses")
		}
	}
	tlsConfig, err := o.TLS.Load("")
	if err != nil {
		return nil, err
	}
	server, err := protocol.NewServer(tlsConfig, o.Peers, func(ctx context.Context, f *protocol.DatagramFlow, r protocol.Request) {
		router.RoutePacketConnectionEx(context.WithValue(ctx, hopLimitKey{}, r.HopLimit), &packetAdapter{packetFlow: f, PacketConn: bufio.NewPacketConn(f)}, adapter.InboundContext{
			Inbound: tag, InboundType: Type, InboundDetour: o.Detour, Destination: M.ParseSocksaddr(r.Target),
		}, func(error) { _ = f.Close() })
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &in{Adapter: inbound.NewAdapter(Type, tag), ctx: ctx, cancel: cancel, router: router, logger: logger, server: server, detour: o.Detour,
		listener: listener.New(listener.Options{Context: ctx, Logger: logger, Network: []string{N.NetworkUDP}, Listen: o.ListenOptions})}, nil
}

func literalTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	ip, ipErr := netip.ParseAddr(host)
	return err == nil && ipErr == nil && ip.Zone() == ""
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
			err := protocol.ServeManagedTCP(h.ctx, socket, h.tcpPeers, func(ctx context.Context, s *protocol.TCPFlow, r protocol.Request) {
				metadata := adapter.InboundContext{Inbound: h.Tag(), InboundType: Type, InboundDetour: h.detour,
					Source: M.SocksaddrFromNet(s.RemoteAddr()), Destination: M.ParseSocksaddr(r.Target)}
				ctx = context.WithValue(ctx, hopLimitKey{}, r.HopLimit)
				if s.IsDatagram() {
					h.router.RoutePacketConnectionEx(ctx, &packetAdapter{packetFlow: s, PacketConn: bufio.NewPacketConn(s)}, metadata, func(error) { _ = s.Close() })
				} else {
					h.router.RouteConnectionEx(ctx, s, metadata, func(error) { _ = s.Close() })
				}
			}, h.authority, hub)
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
	tcp         *protocol.TCPClient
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
		client.SetManagedAuthority(authority)
		return &out{Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, networks, o.DialerOptions), tcp: client, udpDisabled: udpDisabled, route: p.Route, grant: p.Grant}, nil
	}
	if o.Managed != nil || o.Transport != "" && o.Transport != "quic" {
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
	return &out{Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, networks, o.DialerOptions), client: client, udpDisabled: udpDisabled, route: o.Route, grant: o.Grant}, nil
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

func (h *out) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	r, err := h.request(ctx, destination)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		if h.tcp != nil {
			return h.tcp.Open(ctx, r)
		}
		return h.client.Open(ctx, r)
	case N.NetworkUDP:
		if h.udpDisabled {
			return nil, net.UnknownNetworkError(network)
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
	r, err := h.request(ctx, destination)
	if err != nil {
		return nil, err
	}
	if h.tcp != nil {
		return h.tcp.OpenPacket(ctx, r)
	}
	return h.client.OpenDatagram(ctx, r)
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
	if stage == adapter.StartStateStart && h.tcp != nil {
		h.tcp.Start()
	}
	return nil
}

func (h *out) Close() error {
	if h.tcp != nil {
		return h.tcp.Close()
	}
	return h.client.Close()
}
