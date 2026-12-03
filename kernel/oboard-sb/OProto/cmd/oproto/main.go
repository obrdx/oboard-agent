// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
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
	CertificateProfiles map[string]oproto.CertificateProfile `json:"certificate_profiles"`
	Transport           string                               `json:"transport"`
	ShareURI            string                               `json:"share_uri"`
	Credential          string                               `json:"credential"`
	TCPPeers            []oproto.TCPPeerConfig               `json:"tcp_peers"`
	Mux                 string                               `json:"mux"`
	Mode                string                               `json:"mode"`
	Listen              string                               `json:"listen"`
	Server              string                               `json:"server"`
	ServerName          string                               `json:"server_name"`
	Target              string                               `json:"target"`
	Route               uint64                               `json:"route_id"`
	Grant               uint64                               `json:"grant_ref"`
	TLS                 oproto.TLSFiles                      `json:"tls"`
	Peers               []oproto.Policy                      `json:"peers"`
}

func run(ctx context.Context, c configuration) error {
	var importedTLS *tls.Config
	var disableDatagrams bool
	if c.ShareURI != "" {
		profile, err := oproto.ParseShareURI(c.ShareURI)
		if err != nil {
			return err
		}
		if c.Mode != "client" || c.Credential != "" || c.Server != "" || c.Transport != "" || c.Mux != "" || c.Route != 0 || c.Grant != 0 || c.ServerName != "" || c.TLS != (oproto.TLSFiles{}) {
			return errors.New("share_uri requires an unambiguous OProto client configuration")
		}
		c.Server, c.Mux = profile.Server, profile.Mux
		disableDatagrams = profile.UDP == "off"
		switch profile.Method {
		case oproto.PSKMethod:
			if profile.UDP == "native" || profile.UDPPort != 0 {
				return errors.New("native UDP channel options are unavailable in this build")
			}
			c.Transport, c.Credential = "tcp", oproto.EncodePSKCredential(profile.Credential)
		case oproto.MTLSMethod:
			importedTLS, err = profile.ResolveCertificate(c.CertificateProfiles)
			if err != nil {
				return err
			}
			c.Transport, c.Route, c.Grant = "quic", profile.Credential.Route, profile.Credential.Grant
		}
	}
	if c.Transport == "tcp" {
		return runNativeTCP(ctx, c)
	}
	if c.Transport != "" && c.Transport != "quic" {
		return errors.New("unsupported OProto transport")
	}
	tlsConfig := importedTLS
	if tlsConfig == nil {
		var err error
		tlsConfig, err = c.TLS.Load(c.ServerName)
		if err != nil {
			return err
		}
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
		server, err := oproto.NewServer(tlsConfig, c.Peers, func(ctx context.Context, flow *oproto.DatagramFlow, r oproto.Request) {
			defer flow.Close()
			target, err := dialer.DialContext(ctx, "udp", r.Target)
			if err != nil {
				_ = flow.HandshakeFailure(err)
				return
			}
			defer target.Close()
			if flow.PacketConnHandshakeSuccess(nil) == nil {
				relayPackets(ctx, flow, target)
			}
		})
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
		}, oproto.ClientOptions{MuxOff: c.Mux == "off", DisableDatagrams: disableDatagrams})
		if err != nil {
			return err
		}
		defer client.Close()
		return serveLocalTCP(ctx, c.Listen, func(ctx context.Context) (net.Conn, error) {
			return client.Open(ctx, oproto.Request{Route: c.Route, Grant: c.Grant, HopLimit: 8, Target: target})
		})
	default:
		return errors.New("OProto demo mode must be client or server")
	}
}

func serveLocalTCP(ctx context.Context, address string, open func(context.Context) (net.Conn, error)) error {
	if address == "" {
		address = "127.0.0.1:10880"
	}
	host, _, err := net.SplitHostPort(address)
	ip, ipErr := netip.ParseAddr(host)
	if err != nil || ipErr != nil || !ip.IsLoopback() {
		return errors.New("demo client listener must be loopback")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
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
				flow, err := open(ctx)
				if err != nil {
					return
				}
				defer flow.Close()
				oproto.Relay(local, flow)
			}()
		default:
			_ = local.Close()
		}
	}
}

func runNativeTCP(ctx context.Context, c configuration) error {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	switch c.Mode {
	case "client":
		p, err := oproto.ParsePSKCredential(c.Credential)
		if err != nil {
			return err
		}
		if c.Route != 0 && c.Route != p.Route || c.Grant != 0 && c.Grant != p.Grant {
			return errors.New("OProto PSK route or grant mismatch")
		}
		target, err := oproto.CanonicalTarget(c.Target)
		if err != nil {
			return err
		}
		if c.Mux != "" && c.Mux != "off" && c.Mux != "on" && c.Mux != "auto" {
			return errors.New("invalid OProto mux mode")
		}
		client := oproto.NewTCPClient(ctx, p, c.Mux == "off", func(ctx context.Context) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", c.Server) })
		defer client.Close()
		return serveLocalTCP(ctx, c.Listen, func(ctx context.Context) (net.Conn, error) {
			return client.Open(ctx, oproto.Request{Route: p.Route, Grant: p.Grant, HopLimit: 8, Target: target})
		})
	case "server":
		peers, err := oproto.ParseTCPPeers(c.TCPPeers)
		if err != nil {
			return err
		}
		for _, peer := range peers {
			host, _, _ := net.SplitHostPort(peer.Target)
			ip, err := netip.ParseAddr(host)
			if err != nil || ip.Zone() != "" {
				return errors.New("demo peer target must be a literal IP address")
			}
		}
		listener, err := net.Listen("tcp", c.Listen)
		if err != nil {
			return err
		}
		defer listener.Close()
		return oproto.ServeTCP(ctx, listener, peers, func(ctx context.Context, flow *oproto.TCPFlow, r oproto.Request) {
			defer flow.Close()
			if flow.IsDatagram() {
				target, err := dialer.DialContext(ctx, "udp", r.Target)
				if err != nil {
					_ = flow.HandshakeFailure(err)
					return
				}
				defer target.Close()
				if flow.PacketConnHandshakeSuccess(nil) == nil {
					relayPackets(ctx, flow, target)
				}
				return
			}
			target, err := dialer.DialContext(ctx, "tcp", r.Target)
			if err != nil {
				_ = flow.HandshakeFailure(err)
				return
			}
			defer target.Close()
			if flow.ConnHandshakeSuccess(target) == nil {
				oproto.Relay(flow, target)
			}
		})
	default:
		return errors.New("OProto demo mode must be client or server")
	}
}

func relayPackets(ctx context.Context, left, right net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = left.Close(); _ = right.Close() })
	defer stop()
	done := make(chan struct{})
	forward := func(dst, src net.Conn) {
		b := make([]byte, 65507)
		for {
			_ = src.SetReadDeadline(time.Now().Add(120 * time.Second))
			n, err := src.Read(b)
			if err != nil {
				break
			}
			if _, err := dst.Write(b[:n]); err != nil {
				break
			}
		}
		_ = left.Close()
		_ = right.Close()
	}
	go func() { defer close(done); forward(left, right) }()
	forward(right, left)
	<-done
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
