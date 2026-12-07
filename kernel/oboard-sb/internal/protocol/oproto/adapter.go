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
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/runtimeuser"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/pipe"
	"github.com/sagernet/sing/service"
)

func applyRuntimeClock(ctx context.Context) {
	var fn func() time.Time
	if clock := service.FromContext[ntp.TimeService](ctx); clock != nil {
		fn = clock.TimeFunc()
	}
	protocol.SetTimeFunc(fn)
}

const Type = "oproto"

type hopLimitKey struct{}

type InboundOptions struct {
	Managed      *protocol.ManagedConfig  `json:"managed,omitempty"`
	ManagedUsers bool                     `json:"managed_users,omitempty"`
	Shaping      *protocol.ShapingConfig  `json:"shaping,omitempty"`
	NativeUDP    bool                     `json:"native_udp,omitempty"`
	Transport    string                   `json:"transport,omitempty"`
	TCPPeers     []protocol.TCPPeerConfig `json:"tcp_peers,omitempty"`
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
	authority    *protocol.ManagedAuthority
	shaping      *protocol.ShapingConfig
	nativeUDP    bool
	managedUsers bool
	transport    string
	peerStore    *protocol.TCPPeerStore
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

var _ runtimeuser.Inbound = (*in)(nil)

func (h *in) RuntimeUsersCapability() string {
	if h.peerStore != nil && h.transport == "tcp" && h.authority == nil {
		return runtimeuser.CapabilityOProto
	}
	return ""
}

func (h *in) ValidateCredential(cred string) error {
	if _, err := protocol.ParsePSKCredential(cred); err != nil {
		return err
	}
	return nil
}

func (h *in) UpdateRuntimeUsers(specs []runtimeuser.Spec) error {
	if h.peerStore == nil || h.authority != nil {
		return errors.New("OProto inbound does not support runtime users")
	}
	if len(specs) == 0 {
		h.peerStore.Replace(nil)
		return nil
	}
	cfg := make([]protocol.TCPPeerConfig, 0, len(specs))
	for _, spec := range specs {
		if spec.Password == "" {
			return errors.New("OProto runtime user requires a credential")
		}
		cfg = append(cfg, protocol.TCPPeerConfig{
			Credential:   spec.Password,
			Targets:      []string{"*:*"},
			AllowPrivate: true,
			RouteTag:     spec.Name,
		})
	}
	peers, err := protocol.ParseTCPPeers(cfg)
	if err != nil {
		return err
	}
	h.peerStore.Replace(peers)
	return nil
}

func (h *in) Snapshot() protocol.InboundSnapshot {
	if h.peerStore != nil {
		snap := h.peerStore.Snapshot()
		snap.Tag = h.Tag()
		snap.Transport = h.transport
		snap.NativeUDP = h.nativeUDP
		snap.ManagedUsers = h.managedUsers
		if h.server != nil {
			qSnap := h.server.Snapshot()
			snap.ActiveLinks += qSnap.ActiveLinks
			snap.ActiveFlows += qSnap.ActiveFlows
		}
		return snap
	}
	if h.server != nil {
		snap := h.server.Snapshot()
		snap.Tag = h.Tag()
		return snap
	}
	return protocol.InboundSnapshot{Tag: h.Tag(), Transport: h.transport}
}

func newInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o InboundOptions) (adapter.Inbound, error) {
	applyRuntimeClock(ctx)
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
		var peers map[[8]byte]protocol.TCPPeer
		if len(o.TCPPeers) > 0 || !o.ManagedUsers {
			peers, err = protocol.ParseTCPPeers(o.TCPPeers)
			if err != nil {
				return nil, err
			}
		}
		ctx, cancel := context.WithCancel(ctx)
		return &in{
			authority:    authority,
			shaping:      o.Shaping,
			managedUsers: o.ManagedUsers,
			transport:    "tcp",
			Adapter:      inbound.NewAdapter(Type, tag),
			ctx:          ctx,
			cancel:       cancel,
			router:       router,
			logger:       logger,
			peerStore:    protocol.NewTCPPeerStore(peers),
			nativeUDP:    o.NativeUDP,
			detour:       o.Detour,
			listener:     listener.New(listener.Options{Context: ctx, Logger: logger, Network: []string{N.NetworkTCP}, Listen: o.ListenOptions}),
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
				User: r.RouteTag, Source: M.SocksaddrFromNet(f.PeerAddr()), Destination: M.ParseSocksaddr(r.Target),
				UDPConnect: !f.HasPacketAddr(),
			}
			router.RoutePacketConnectionEx(context.WithValue(ctx, hopLimitKey{}, r.HopLimit), &packetAdapter{packetFlow: f, PacketConn: newOProtoPacketConn(f)}, metadata, func(error) { _ = f.Close() })
		})
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithCancel(ctx)
		return &in{
			authority: authority,
			shaping:   o.Shaping,
			transport: "auto",
			Adapter:   inbound.NewAdapter(Type, tag),
			ctx:       ctx,
			cancel:    cancel,
			router:    router,
			logger:    logger,
			peerStore: protocol.NewTCPPeerStore(peers),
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
			User: r.RouteTag, Source: M.SocksaddrFromNet(f.PeerAddr()), Destination: M.ParseSocksaddr(r.Target),
			UDPConnect: !f.HasPacketAddr(),
		}
		router.RoutePacketConnectionEx(context.WithValue(ctx, hopLimitKey{}, r.HopLimit), &packetAdapter{packetFlow: f, PacketConn: newOProtoPacketConn(f)}, metadata, func(error) { _ = f.Close() })
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &in{transport: "quic", Adapter: inbound.NewAdapter(Type, tag), ctx: ctx, cancel: cancel, router: router, logger: logger, server: server, detour: o.Detour,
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
	if h.peerStore != nil && h.server != nil {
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
				err := protocol.ServeTCPWithOptions(h.ctx, tcpSocket, nil, func(ctx context.Context, s *protocol.TCPFlow, r protocol.Request) {
					metadata := adapter.InboundContext{
						Inbound: h.Tag(), InboundType: Type, InboundDetour: h.detour,
						User:   r.RouteTag,
						Source: M.SocksaddrFromNet(s.RemoteAddr()), Destination: M.ParseSocksaddr(r.Target),
					}
					ctx = context.WithValue(ctx, hopLimitKey{}, r.HopLimit)
					if s.IsDatagram() {
						metadata.UDPConnect = !s.HasPacketAddr()
						h.router.RoutePacketConnectionEx(ctx, &packetAdapter{packetFlow: s, PacketConn: newOProtoPacketConn(s)}, metadata, func(error) { _ = s.Close() })
					} else {
						h.router.RouteConnectionEx(ctx, s, metadata, func(error) { _ = s.Close() })
					}
				}, protocol.TCPServerOptions{Authority: h.authority, Shaping: h.shaping, PeerStore: h.peerStore})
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
	if h.peerStore != nil {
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
			err := protocol.ServeTCPWithOptions(h.ctx, socket, nil, func(ctx context.Context, s *protocol.TCPFlow, r protocol.Request) {
				metadata := adapter.InboundContext{
					Inbound: h.Tag(), InboundType: Type, InboundDetour: h.detour,
					User:   r.RouteTag,
					Source: M.SocksaddrFromNet(s.RemoteAddr()), Destination: M.ParseSocksaddr(r.Target),
				}
				ctx = context.WithValue(ctx, hopLimitKey{}, r.HopLimit)
				if s.IsDatagram() {
					metadata.UDPConnect = !s.HasPacketAddr()
					h.router.RoutePacketConnectionEx(ctx, &packetAdapter{packetFlow: s, PacketConn: newOProtoPacketConn(s)}, metadata, func(error) { _ = s.Close() })
				} else {
					h.router.RouteConnectionEx(ctx, s, metadata, func(error) { _ = s.Close() })
				}
			}, protocol.TCPServerOptions{Authority: h.authority, Hub: hub, Shaping: h.shaping, PeerStore: h.peerStore})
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
	applyRuntimeClock(ctx)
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

func (h *out) openPacketFlow(ctx context.Context, destination M.Socksaddr, packetAddr bool) (protocol.PacketConn, error) {
	if h.quicMode == protocol.QuicModeReject && destination.Port == 443 {
		return nil, errors.New("OProto QUIC over UDP/443 rejected by policy")
	}
	r, err := h.request(ctx, destination)
	if err != nil {
		return nil, err
	}
	r.PacketAddr = packetAddr
	if h.dual != nil {
		return h.dual.OpenPacket(ctx, r)
	}
	if h.tcp != nil {
		return h.tcp.OpenPacket(ctx, r)
	}
	flow, err := h.client.OpenDatagram(ctx, r)
	if err != nil {
		return nil, err
	}
	if h.quicMode != "" {
		flow.SetQuicMode(h.quicMode)
	}
	return flow, nil
}

func (h *out) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		r, err := h.request(ctx, destination)
		if err != nil {
			return nil, err
		}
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
		return h.openPacketFlow(ctx, destination, false)
	default:
		return nil, net.UnknownNetworkError(network)
	}
}

func (h *out) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.udpDisabled {
		return nil, net.UnknownNetworkError(N.NetworkUDP)
	}
	// Open a single Full Cone (PacketAddr) OProto UDP session per client association so the
	// exit node preserves one unconnected UDP socket (Endpoint-Independent Mapping + Filtering).
	if destination.IsValid() && destination.Port > 0 {
		flow, err := h.openPacketFlow(ctx, destination, true)
		if err != nil {
			return nil, err
		}
		return newOProtoPacketConn(flow), nil
	}
	return newLazyFullConePacketConn(ctx, h), nil
}

type packetBatchReader interface {
	ReadPackets(max int, alloc func(int) *buf.Buffer) ([]*buf.Buffer, []net.Addr, error)
}

type oprotoPacketBatchWaiter struct {
	reader  packetBatchReader
	options N.ReadWaitOptions
}

func (w *oprotoPacketBatchWaiter) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	w.options = options
	return false
}

func (w *oprotoPacketBatchWaiter) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	batchSize := w.options.BatchSize
	if batchSize <= 0 {
		batchSize = 32
	}
	buffers, addrs, err := w.reader.ReadPackets(batchSize, func(n int) *buf.Buffer {
		return w.options.NewBufferSize(max(n, 1))
	})
	if err != nil {
		return nil, nil, err
	}
	dests := make([]M.Socksaddr, len(addrs))
	for i, addr := range addrs {
		w.options.PostReturn(buffers[i])
		dests[i] = M.SocksaddrFromNet(addr).Unwrap()
	}
	return buffers, dests, nil
}

// oprotoPacketConn implements N.NetPacketConn + batch UDP interfaces directly so M.Socksaddr
// (both IP and FQDN) passes through without .UDPAddr() mangling and high-PPS bursts drain in batches.
type oprotoPacketConn struct {
	net.PacketConn
}

var (
	_ N.NetPacketConn              = (*oprotoPacketConn)(nil)
	_ N.PacketBatchWriter          = (*oprotoPacketConn)(nil)
	_ N.PacketBatchReadWaitCreator = (*oprotoPacketConn)(nil)
)

func newOProtoPacketConn(conn net.PacketConn) *oprotoPacketConn {
	return &oprotoPacketConn{PacketConn: conn}
}

func (c *oprotoPacketConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	if reader, ok := c.PacketConn.(packetBatchReader); ok {
		return &oprotoPacketBatchWaiter{reader: reader}, true
	}
	return nil, false
}

func (c *oprotoPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, addr, err := c.PacketConn.ReadFrom(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	return M.SocksaddrFromNet(addr).Unwrap(), nil
}

func (c *oprotoPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	var addr net.Addr
	if destination.IsIP() {
		addr = destination.UDPAddr()
	} else if destination.IsValid() {
		addr = destination
	}
	_, err := c.PacketConn.WriteTo(buffer.Bytes(), addr)
	return err
}

func (c *oprotoPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	var firstErr error
	for i, buffer := range buffers {
		if buffer == nil {
			continue
		}
		if firstErr != nil {
			buffer.Release()
			continue
		}
		var dest M.Socksaddr
		if i < len(destinations) {
			dest = destinations[i]
		}
		if err := c.WritePacket(buffer, dest); err != nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *oprotoPacketConn) Upstream() any {
	return c.PacketConn
}

// lazyFullConePacketConn defers opening the single Full Cone OProto UDP session until the
// first WriteTo/WritePacket when ListenPacket was invoked with an unspecified destination.
type lazyFullConePacketConn struct {
	parentCtx    context.Context
	out          *out
	mu           sync.Mutex
	openMu       sync.Mutex
	closed       bool
	flow         protocol.PacketConn
	ready        chan struct{}
	done         chan struct{}
	readDeadline pipe.Deadline
	readDead     time.Time
	writeDead    time.Time
}

var _ N.NetPacketConn = (*lazyFullConePacketConn)(nil)

func newLazyFullConePacketConn(ctx context.Context, o *out) *lazyFullConePacketConn {
	return &lazyFullConePacketConn{
		parentCtx:    ctx,
		out:          o,
		ready:        make(chan struct{}),
		done:         make(chan struct{}),
		readDeadline: pipe.MakeDeadline(),
	}
}

func (l *lazyFullConePacketConn) ensureFlow(destination M.Socksaddr) (protocol.PacketConn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if l.flow != nil {
		f := l.flow
		l.mu.Unlock()
		return f, nil
	}
	l.mu.Unlock()

	l.openMu.Lock()
	defer l.openMu.Unlock()
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if l.flow != nil {
		f := l.flow
		l.mu.Unlock()
		return f, nil
	}
	l.mu.Unlock()

	if !destination.IsValid() || destination.Port == 0 {
		return nil, errors.New("OProto packet session requires a valid destination")
	}
	flow, err := l.out.openPacketFlow(l.parentCtx, destination, true)
	if err != nil {
		return nil, err
	}

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = flow.Close()
		return nil, net.ErrClosed
	}
	if !l.readDead.IsZero() {
		_ = flow.SetReadDeadline(l.readDead)
	}
	if !l.writeDead.IsZero() {
		_ = flow.SetWriteDeadline(l.writeDead)
	}
	l.flow = flow
	close(l.ready)
	l.mu.Unlock()
	return flow, nil
}

func (l *lazyFullConePacketConn) waitFlow() (protocol.PacketConn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if l.flow != nil {
		f := l.flow
		l.mu.Unlock()
		return f, nil
	}
	l.mu.Unlock()

	select {
	case <-l.ready:
		l.mu.Lock()
		f := l.flow
		closed := l.closed
		l.mu.Unlock()
		if closed || f == nil {
			return nil, net.ErrClosed
		}
		return f, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.readDeadline.Wait():
		return nil, os.ErrDeadlineExceeded
	}
}

func (l *lazyFullConePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	flow, err := l.waitFlow()
	if err != nil {
		return 0, nil, err
	}
	return flow.ReadFrom(p)
}

func (l *lazyFullConePacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, addr, err := l.ReadFrom(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	return M.SocksaddrFromNet(addr).Unwrap(), nil
}

func (l *lazyFullConePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var dest M.Socksaddr
	if addr != nil {
		dest = M.SocksaddrFromNet(addr).Unwrap()
	}
	flow, err := l.ensureFlow(dest)
	if err != nil {
		return 0, err
	}
	return flow.WriteTo(p, addr)
}

func (l *lazyFullConePacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	flow, err := l.ensureFlow(destination)
	if err != nil {
		return err
	}
	var addr net.Addr
	if destination.IsIP() {
		addr = destination.UDPAddr()
	} else if destination.IsValid() {
		addr = destination
	}
	_, err = flow.WriteTo(buffer.Bytes(), addr)
	return err
}

func (l *lazyFullConePacketConn) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.done)
	f := l.flow
	l.mu.Unlock()
	if f != nil {
		return f.Close()
	}
	return nil
}

func (l *lazyFullConePacketConn) LocalAddr() net.Addr {
	l.mu.Lock()
	f := l.flow
	l.mu.Unlock()
	if f != nil {
		return f.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (l *lazyFullConePacketConn) SetDeadline(t time.Time) error {
	_ = l.SetReadDeadline(t)
	return l.SetWriteDeadline(t)
}

func (l *lazyFullConePacketConn) SetReadDeadline(t time.Time) error {
	l.readDeadline.Set(t)
	l.mu.Lock()
	l.readDead = t
	f := l.flow
	l.mu.Unlock()
	if f != nil {
		return f.SetReadDeadline(t)
	}
	return nil
}

func (l *lazyFullConePacketConn) SetWriteDeadline(t time.Time) error {
	l.mu.Lock()
	l.writeDead = t
	f := l.flow
	l.mu.Unlock()
	if f != nil {
		return f.SetWriteDeadline(t)
	}
	return nil
}

func (l *lazyFullConePacketConn) Upstream() any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.flow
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
func (p *packetAdapter) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	if creator, ok := p.PacketConn.(N.PacketBatchReadWaitCreator); ok {
		return creator.CreatePacketBatchReadWaiter()
	}
	return nil, false
}

func (p *packetAdapter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if writer, ok := p.PacketConn.(N.PacketBatchWriter); ok {
		return writer.WritePacketBatch(buffers, destinations)
	}
	var firstErr error
	for i, buffer := range buffers {
		if buffer == nil {
			continue
		}
		if firstErr != nil {
			buffer.Release()
			continue
		}
		var dest M.Socksaddr
		if i < len(destinations) {
			dest = destinations[i]
		}
		if err := p.WritePacket(buffer, dest); err != nil {
			firstErr = err
		}
	}
	return firstErr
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

func (h *out) CloseIdleConnections() {
	if h.dual != nil {
		h.dual.CloseIdleConnections()
	} else if h.tcp != nil {
		h.tcp.CloseIdleConnections()
	} else if h.client != nil {
		h.client.CloseIdleConnections()
	}
}

func (h *out) InterfaceUpdated(_ context.Context) {
	if h.dual != nil {
		h.dual.Reset()
	} else if h.tcp != nil {
		h.tcp.Reset()
	} else if h.client != nil {
		h.client.Reset()
	}
}

func (h *out) Snapshot() protocol.OutboundSnapshot {
	var snap protocol.OutboundSnapshot
	if h.dual != nil {
		snap = h.dual.Snapshot()
	} else if h.tcp != nil {
		snap = h.tcp.Snapshot()
	} else if h.client != nil {
		snap = h.client.Snapshot()
	}
	snap.Tag = h.Tag()
	if h.udpDisabled {
		snap.UDPMode = "off"
		snap.NativeUDPState = "off"
	}
	return snap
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

// DiagnosticsSnapshot aggregates live OProto inbound and outbound diagnostics for the kernel API.
type DiagnosticsSnapshot struct {
	Inbounds  []protocol.InboundSnapshot  `json:"inbounds"`
	Outbounds []protocol.OutboundSnapshot `json:"outbounds"`
}

// CollectDiagnostics collects live OProto inbound and outbound state from a running sing-box instance.
func CollectDiagnostics(instance *box.Box) DiagnosticsSnapshot {
	snap := DiagnosticsSnapshot{
		Inbounds:  []protocol.InboundSnapshot{},
		Outbounds: []protocol.OutboundSnapshot{},
	}
	if instance == nil {
		return snap
	}
	for _, inboundItem := range instance.Inbound().Inbounds() {
		if item, ok := inboundItem.(*in); ok {
			snap.Inbounds = append(snap.Inbounds, item.Snapshot())
		}
	}
	for _, outboundItem := range instance.Outbound().Outbounds() {
		if item, ok := outboundItem.(*out); ok {
			snap.Outbounds = append(snap.Outbounds, item.Snapshot())
		}
	}
	return snap
}
