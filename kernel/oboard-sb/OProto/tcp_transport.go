// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"sync"
)

type TCPClient struct {
	dial       func(context.Context) (net.Conn, error)
	credential PSKCredential
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	links      []*TCPLink
	muxOff     bool
}

func NewTCPClient(ctx context.Context, p PSKCredential, muxOff bool, dial func(context.Context) (net.Conn, error)) *TCPClient {
	ctx, cancel := context.WithCancel(ctx)
	return &TCPClient{dial: dial, credential: p, ctx: ctx, cancel: cancel, muxOff: muxOff}
}

func (c *TCPClient) Open(ctx context.Context, r Request) (*TCPFlow, error) {
	return c.open(ctx, r, false)
}
func (c *TCPClient) OpenPacket(ctx context.Context, r Request) (*TCPFlow, error) {
	return c.open(ctx, r, true)
}
func (c *TCPClient) open(ctx context.Context, r Request, packet bool) (*TCPFlow, error) {
	for attempts := 0; attempts < 4; attempts++ {
		link, err := c.getLink(ctx)
		if err != nil {
			return nil, err
		}
		var flow *TCPFlow
		if packet {
			flow, err = link.openPacket(ctx, r)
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

func (c *TCPClient) getLink(ctx context.Context) (*TCPLink, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ctx.Err(); err != nil {
		return nil, err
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
		return selected, nil
	}
	if len(c.links) >= 4 {
		return nil, errors.New("OProto TCP link pool capacity exhausted")
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	socket, err := c.dial(dialCtx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(dialCtx, func() { _ = socket.Close() })
	link, err := OpenTCPLink(c.ctx, socket, c.credential)
	if !stop() && err == nil {
		_ = link.Close()
		return nil, dialCtx.Err()
	}
	if err != nil {
		return nil, err
	}
	if c.muxOff {
		link.mu.Lock()
		link.capacity = min(link.capacity, 1)
		link.mu.Unlock()
	}
	c.links = append(c.links, link)
	return link, nil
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

func ServeTCP(ctx context.Context, listener net.Listener, peers map[[8]byte]TCPPeer, handler TCPHandler) error {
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
				_ = ServeTCPLink(ctx, c, peers, handler)
			})
		default:
			_ = c.Close()
		}
	}
}
