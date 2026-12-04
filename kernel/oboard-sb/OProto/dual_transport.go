// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	defaultDualQUICProbeTimeout = 2 * time.Second
	defaultDualBackoffMin       = 10 * time.Second
	defaultDualBackoffMax       = 120 * time.Second
)

// DualClient prefers an OProto QUIC transport when UDP is reachable and automatically
// fails over to an OProto Native TCP (+ UoT) client with exponential backoff when UDP
// is blocked or QUIC handshakes fail, re-probing QUIC after the backoff interval.
type DualClient struct {
	quic         *Client
	tcp          *TCPClient
	probeTimeout time.Duration
	backoffMin   time.Duration
	backoffMax   time.Duration
	quicMode     string

	mu           sync.Mutex
	degraded     bool
	failStreak   int
	backoffUntil time.Time
}

type DualClientOptions struct {
	ProbeTimeout time.Duration
	BackoffMin   time.Duration
	BackoffMax   time.Duration
}

func NewDualClient(quicClient *Client, tcpClient *TCPClient, opts ...DualClientOptions) (*DualClient, error) {
	if quicClient == nil || tcpClient == nil {
		return nil, errors.New("OProto DualClient requires both QUIC and TCP clients")
	}
	d := &DualClient{
		quic:         quicClient,
		tcp:          tcpClient,
		probeTimeout: defaultDualQUICProbeTimeout,
		backoffMin:   defaultDualBackoffMin,
		backoffMax:   defaultDualBackoffMax,
		quicMode:     QuicModeAllow,
	}
	if len(opts) != 0 {
		if opts[0].ProbeTimeout > 0 {
			d.probeTimeout = opts[0].ProbeTimeout
		}
		if opts[0].BackoffMin > 0 {
			d.backoffMin = opts[0].BackoffMin
		}
		if opts[0].BackoffMax > 0 {
			d.backoffMax = opts[0].BackoffMax
		}
	}
	return d, nil
}

func (d *DualClient) SetQuicMode(mode string) error {
	if err := d.tcp.SetQuicMode(mode); err != nil {
		return err
	}
	if mode == "" {
		mode = QuicModeAllow
	}
	d.mu.Lock()
	d.quicMode = mode
	d.mu.Unlock()
	return nil
}

func (d *DualClient) Start() {
	d.tcp.Start()
}

func (d *DualClient) ActiveTransport() string {
	d.mu.Lock()
	degraded := d.degraded
	d.mu.Unlock()
	if degraded {
		return "tcp"
	}
	return "quic"
}

func (d *DualClient) shouldTryQUIC(now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.degraded || !now.Before(d.backoffUntil)
}

func (d *DualClient) recordQUICSuccess() {
	d.mu.Lock()
	d.degraded = false
	d.failStreak = 0
	d.backoffUntil = time.Time{}
	d.mu.Unlock()
}

func (d *DualClient) recordQUICFailure(now time.Time) {
	d.mu.Lock()
	d.degraded = true
	d.failStreak++
	shift := min(d.failStreak-1, 4)
	backoff := min(d.backoffMin<<shift, d.backoffMax)
	d.backoffUntil = now.Add(backoff)
	d.mu.Unlock()
}

func (d *DualClient) hasWarmQUIC() bool {
	d.quic.mu.Lock()
	warm := d.quic.link != nil && d.quic.link.conn.Context().Err() == nil
	d.quic.mu.Unlock()
	return warm
}

func (d *DualClient) Open(ctx context.Context, r Request) (net.Conn, error) {
	now := time.Now()
	if d.shouldTryQUIC(now) {
		qctx := ctx
		var cancel context.CancelFunc
		if !d.hasWarmQUIC() {
			qctx, cancel = context.WithTimeout(ctx, d.probeTimeout)
		}
		stream, err := d.quic.Open(qctx, r)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			d.recordQUICSuccess()
			return stream, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		d.recordQUICFailure(time.Now())
	}
	return d.tcp.Open(ctx, r)
}

// PacketConn is implemented by both *DatagramFlow and *TCPFlow, allowing DualClient
// packet flows to satisfy both net.Conn and net.PacketConn callers cleanly.
type PacketConn interface {
	net.Conn
	net.PacketConn
}

func (d *DualClient) OpenPacket(ctx context.Context, r Request) (PacketConn, error) {
	d.mu.Lock()
	mode := d.quicMode
	d.mu.Unlock()
	if mode == QuicModeReject && isQUICTarget(r.Target) {
		return nil, errQUICRejected
	}
	now := time.Now()
	if d.shouldTryQUIC(now) {
		qctx := ctx
		var cancel context.CancelFunc
		if !d.hasWarmQUIC() {
			qctx, cancel = context.WithTimeout(ctx, d.probeTimeout)
		}
		flow, err := d.quic.OpenDatagram(qctx, r)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			flow.SetQuicMode(mode)
			d.recordQUICSuccess()
			return flow, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		d.recordQUICFailure(time.Now())
	}
	return d.tcp.OpenPacket(ctx, r)
}

func (d *DualClient) CloseIdleConnections() {
	d.quic.CloseIdleConnections()
	d.tcp.CloseIdleConnections()
}

func (d *DualClient) Reset() {
	d.quic.Reset()
	d.tcp.Reset()
}

func (d *DualClient) Snapshot() OutboundSnapshot {
	snap := d.tcp.Snapshot()
	qSnap := d.quic.Snapshot()
	snap.Transport = "auto"
	snap.ActiveTransport = d.ActiveTransport()
	if snap.ActiveTransport == "quic" {
		snap.ActiveLinks = qSnap.ActiveLinks
		snap.DrainingLinks = qSnap.DrainingLinks
		snap.ActiveFlows = qSnap.ActiveFlows
		snap.ActiveUDPFlows = qSnap.ActiveUDPFlows
	} else {
		snap.ActiveLinks += qSnap.ActiveLinks
		snap.DrainingLinks += qSnap.DrainingLinks
		snap.ActiveFlows += qSnap.ActiveFlows
		snap.ActiveUDPFlows += qSnap.ActiveUDPFlows
	}
	return snap
}

func (d *DualClient) Close() error {
	return errors.Join(d.quic.Close(), d.tcp.Close())
}
