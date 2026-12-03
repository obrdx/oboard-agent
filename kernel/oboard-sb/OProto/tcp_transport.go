// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

type NativeUDPOptions struct {
	Dial     func(context.Context) (net.Conn, error)
	Required bool
}

type TCPClient struct {
	authority  *ManagedAuthority
	native     NativeUDPOptions
	dial       func(context.Context) (net.Conn, error)
	credential PSKCredential
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	links      []*TCPLink
	muxOff     bool
}

func NewTCPClient(ctx context.Context, p PSKCredential, muxOff bool, dial func(context.Context) (net.Conn, error), native ...NativeUDPOptions) *TCPClient {
	ctx, cancel := context.WithCancel(ctx)
	client := &TCPClient{dial: dial, credential: p, ctx: ctx, cancel: cancel, muxOff: muxOff}
	if len(native) != 0 {
		client.native = native[0]
	}
	return client
}

// SetManagedAuthority must be called before opening a flow.
func (c *TCPClient) SetManagedAuthority(authority *ManagedAuthority) {
	c.authority = authority
}

func (c *TCPClient) Start() {
	if c.authority != nil {
		c.authority.start(c.ctx, c.credential.Handle)
	}
}

func (c *TCPClient) Open(ctx context.Context, r Request) (*TCPFlow, error) {
	return c.open(ctx, r, false)
}
func (c *TCPClient) OpenPacket(ctx context.Context, r Request) (*TCPFlow, error) {
	return c.open(ctx, r, true)
}
func (c *TCPClient) open(ctx context.Context, r Request, packet bool) (*TCPFlow, error) {
	for attempts := 0; attempts < 4; attempts++ {
		var request *Request
		if !packet {
			request = &r
		}
		link, earlyFlow, err := c.getLink(ctx, request)
		if err != nil {
			return nil, err
		}
		if earlyFlow != nil {
			return earlyFlow, nil
		}
		var flow *TCPFlow
		if packet {
			useNative := false
			if link.nativeUDP != nil {
				probe, cancel := context.WithTimeout(ctx, 4*time.Second)
				err = link.nativeUDP.await(probe)
				cancel()
				useNative = err == nil
			}
			if c.native.Required && !useNative {
				return nil, errNativeUDPUnavailable
			}
			flow, err = link.openPacket(ctx, r, useNative)
		} else {
			flow, err = link.Open(ctx, r)
		}
		// Capacity rejection precedes OPEN. Never replay requests that reached the link.
		if !errors.Is(err, errTCPLinkCapacity) {
			return flow, err
		}
	}
	return nil, errTCPLinkCapacity
}

func (c *TCPClient) getLink(ctx context.Context, request *Request) (*TCPLink, *TCPFlow, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ctx.Err(); err != nil {
		return nil, nil, err
	}
	var selected *TCPLink
	kept := c.links[:0]
	for _, link := range c.links {
		link.mu.Lock()
		closed := link.closed
		available := !closed && !link.draining && len(link.flows) < link.capacity
		link.mu.Unlock()
		if closed {
			continue
		}
		kept = append(kept, link)
		if selected == nil && available {
			selected = link
		}
	}
	clear(c.links[len(kept):])
	c.links = kept
	if selected != nil {
		return selected, nil, nil
	}
	if len(c.links) >= 4 {
		return nil, nil, errors.New("OProto TCP link pool capacity exhausted")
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
	if c.native.Dial != nil {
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
	var link *TCPLink
	var flow *TCPFlow
	var epoch [16]byte
	if c.authority != nil && request != nil {
		epoch = c.authority.currentEpoch()
	}
	if epoch == [16]byte{} {
		link, err = openTCPLink(c.ctx, socket, c.credential, hub, expected)
	} else {
		var early []byte
		early, err = makeEarlyOpen(*request, nil, hub != nil)
		if err == nil {
			var keys tcpKeys
			keys, err = negotiateTCPClient(socket, c.credential, early, epoch)
			if errors.Is(err, errColdReplayDisabled) {
				c.authority.clearEpoch(epoch)
			}
			if err == nil {
				link, err = startTCPLink(c.ctx, socket, keys, nil, nil, hub, expected, hub != nil)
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
	if c.muxOff {
		link.mu.Lock()
		link.capacity = min(link.capacity, 1)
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
	Credential string `json:"credential"`
	Target     string `json:"target"`
}

func ParseTCPPeers(config []TCPPeerConfig) (map[[8]byte]TCPPeer, error) {
	peers := make(map[[8]byte]TCPPeer, len(config))
	for _, item := range config {
		p, err := ParsePSKCredential(item.Credential)
		if err != nil {
			return nil, err
		}
		target, err := CanonicalTarget(item.Target)
		if err != nil {
			return nil, err
		}
		if _, exists := peers[p.Handle]; exists {
			return nil, errors.New("duplicate OProto key handle")
		}
		peers[p.Handle] = TCPPeer{p, target}
	}
	if len(peers) == 0 {
		return nil, errors.New("OProto native TCP requires an explicit peer policy")
	}
	return peers, nil
}

func ServeTCP(ctx context.Context, listener net.Listener, peers map[[8]byte]TCPPeer, handler TCPHandler, hubs ...*NativeUDPHub) error {
	return ServeManagedTCP(ctx, listener, peers, handler, nil, hubs...)
}

func ServeManagedTCP(ctx context.Context, listener net.Listener, peers map[[8]byte]TCPPeer, handler TCPHandler, authority *ManagedAuthority, hubs ...*NativeUDPHub) error {
	ctx, cancel := context.WithCancel(ctx)
	var links sync.WaitGroup
	defer func() { cancel(); links.Wait() }()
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
				_ = serveTCPLink(ctx, c, peers, handler, authority, hubs...)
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
