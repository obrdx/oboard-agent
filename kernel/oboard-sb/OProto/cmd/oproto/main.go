// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/OProto"
)

type configuration struct {
	Mode       string          `json:"mode"`
	Listen     string          `json:"listen"`
	Server     string          `json:"server"`
	ServerName string          `json:"server_name"`
	Target     string          `json:"target"`
	Route      uint64          `json:"route_id"`
	Grant      uint64          `json:"grant_ref"`
	TLS        oproto.TLSFiles `json:"tls"`
	Peers      []oproto.Policy `json:"peers"`
}

func run(ctx context.Context, c configuration) error {
	tlsConfig, err := c.TLS.Load(c.ServerName)
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	switch c.Mode {
	case "server":
		for _, p := range c.Peers {
			host, _, err := net.SplitHostPort(p.Target)
			ip, ipErr := netip.ParseAddr(host)
			if err != nil || ipErr != nil || ip.Zone() != "" {
				return errors.New("demo peer target must be a literal IP address")
			}
		}
		server, err := oproto.NewServer(tlsConfig, c.Peers)
		if err != nil {
			return err
		}
		socket, err := net.ListenPacket("udp", c.Listen)
		if err != nil {
			return err
		}
		defer socket.Close()
		listener, err := server.Listen(socket)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "OProto QUIC server listening on", socket.LocalAddr())
		return server.Serve(ctx, listener, func(ctx context.Context, flow *oproto.Stream, r oproto.Request) {
			defer flow.Close()
			target, err := dialer.DialContext(ctx, "tcp", r.Target)
			if err != nil {
				_ = flow.HandshakeFailure(err)
				return
			}
			defer target.Close()
			if err = flow.ConnHandshakeSuccess(target); err == nil {
				oproto.Relay(flow, target)
			}
		})
	case "client":
		if _, _, err := net.SplitHostPort(c.Server); err != nil {
			return errors.New("demo server must include a port")
		}
		target, err := oproto.CanonicalTarget(c.Target)
		if err != nil || c.Route == 0 || c.Grant == 0 {
			return errors.New("demo client requires target, route_id and grant_ref")
		}
		client, err := oproto.NewClient(tlsConfig, func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "udp", c.Server)
		})
		if err != nil {
			return err
		}
		defer client.Close()
		if c.Listen == "" {
			c.Listen = "127.0.0.1:10880"
		}
		host, _, err := net.SplitHostPort(c.Listen)
		ip, ipErr := netip.ParseAddr(host)
		if err != nil || ipErr != nil || !ip.IsLoopback() {
			return errors.New("demo client listener must be loopback")
		}
		listener, err := net.Listen("tcp", c.Listen)
		if err != nil {
			return err
		}
		defer listener.Close()
		context.AfterFunc(ctx, func() { listener.Close() })
		fmt.Fprintln(os.Stderr, "OProto client listening on", listener.Addr())
		slots := make(chan struct{}, 64)
		for {
			local, err := listener.Accept()
			if err != nil {
				return err
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					defer local.Close()
					flow, err := client.Open(ctx, oproto.Request{Route: c.Route, Grant: c.Grant, HopLimit: 8, Target: target})
					if err != nil {
						return
					}
					defer flow.Close()
					oproto.Relay(local, flow)
				}()
			default:
				local.Close()
			}
		}
	default:
		return errors.New("OProto demo mode must be client or server")
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: oproto CONFIG.json")
		os.Exit(2)
	}
	file, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot open configuration")
		os.Exit(1)
	}
	defer file.Close()
	var config configuration
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&config); err != nil || decoder.Decode(new(any)) != io.EOF {
		fmt.Fprintln(os.Stderr, "invalid OProto demo configuration")
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err = run(ctx, config); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
