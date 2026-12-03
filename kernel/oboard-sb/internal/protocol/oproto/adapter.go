// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	protocol "github.com/OboardProject/oboard-agent/kernel/oboard-sb/OProto"
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/boxnet/common/dialer"
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/boxnet/common/listener"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const Type = "oproto"

type hopLimitKey struct{}

type InboundOptions struct {
	option.ListenOptions
	TLS   protocol.TLSFiles `json:"tls"`
	Peers []protocol.Policy `json:"peers"`
}

type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	TLS        protocol.TLSFiles `json:"tls"`
	ServerName string            `json:"server_name"`
	Route      uint64            `json:"route_id"`
	Grant      uint64            `json:"grant_ref"`
}

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[InboundOptions](registry, Type, newInbound)
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, Type, newOutbound)
}

type in struct {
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
	server, err := protocol.NewServer(tlsConfig, o.Peers)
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
	outbound.Adapter
	client       *protocol.Client
	route, grant uint64
}

func newOutbound(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, o OutboundOptions) (adapter.Outbound, error) {
	if o.Route == 0 || o.Grant == 0 || o.Server == "" || o.ServerPort == 0 {
		return nil, errors.New("OProto requires server, port, route_id and grant_ref")
	}
	d, err := dialer.New(ctx, o.DialerOptions, o.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	tlsConfig, err := o.TLS.Load(o.ServerName)
	if err != nil {
		return nil, err
	}
	client, err := protocol.NewClient(tlsConfig, func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, N.NetworkUDP, o.ServerOptions.Build())
	})
	if err != nil {
		return nil, err
	}
	return &out{Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP}, o.DialerOptions), client: client, route: o.Route, grant: o.Grant}, nil
}

func (h *out) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, net.UnknownNetworkError(network)
	}
	hops := byte(8)
	if remaining, ok := ctx.Value(hopLimitKey{}).(byte); ok {
		if remaining <= 1 {
			return nil, errors.New("OProto hop limit exhausted")
		}
		hops = remaining - 1
	}
	return h.client.Open(ctx, protocol.Request{Route: h.route, Grant: h.grant, HopLimit: hops, Target: destination.String()})
}

func (h *out) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("OProto data-plane datagrams are unsupported by this build")
}

func (h *out) Close() error { return h.client.Close() }
