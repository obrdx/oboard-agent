// SPDX-License-Identifier: GPL-3.0-or-later

package mieru

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	boxoption "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestBuildServerConfigExpandsEveryPort(t *testing.T) {
	factory := &listenerFactory{}
	config, err := buildServerConfig(InboundOptions{
		ListenPortRanges:    []string{"8965-8966"},
		Users:               []User{{Name: "oboard-u7", Password: "secret"}},
		Transport:           "TCP",
		UserHintIsMandatory: true,
		ListenOptions:       boxoption.ListenOptions{ListenPort: 8964},
	}, factory)
	if err != nil {
		t.Fatal(err)
	}
	bindings := config.Config.GetPortBindings()
	if len(bindings) != 3 || bindings[0].GetPort() != 8964 || bindings[2].GetPort() != 8966 {
		t.Fatalf("port bindings = %#v", bindings)
	}
	if config.StreamListenerFactory != factory || config.PacketListenerFactory != factory {
		t.Fatal("sing-box listener factory was not installed")
	}
	if !config.Config.GetAdvancedSettings().GetUserHintIsMandatory() {
		t.Fatal("mandatory user hint was not retained")
	}
}

func TestBuildClientConfigSupportsDomainAndMultiplePorts(t *testing.T) {
	config, err := buildClientConfig(OutboundOptions{
		ServerOptions:    boxoption.ServerOptions{Server: "edge.example.com", ServerPort: 8964},
		ServerPortRanges: []string{"8965-8966"},
		Transport:        "UDP",
		Username:         "oboard-u7",
		Password:         "secret",
		Multiplexing:     "MULTIPLEXING_HIGH",
	}, mieruDialer{dialer: stubDialer{}}, dnsResolver{})
	if err != nil {
		t.Fatal(err)
	}
	server := config.Profile.GetServers()[0]
	if server.GetDomainName() != "edge.example.com" || len(server.GetPortBindings()) != 3 {
		t.Fatalf("client server = %#v", server)
	}
	if config.Resolver == nil || config.DNSConfig == nil || !config.DNSConfig.BypassDialerDNS {
		t.Fatalf("client DNS integration missing: %#v", config)
	}
	if got := config.Profile.GetMultiplexing().GetLevel().String(); got != "MULTIPLEXING_HIGH" {
		t.Fatalf("multiplexing = %s", got)
	}
}

type stubDialer struct{}

func (stubDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("not implemented")
}

func (stubDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

type capturePacketConn struct {
	written [][]byte
}

func (c *capturePacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, errors.New("eof") }
func (c *capturePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.written = append(c.written, append([]byte(nil), p...))
	return len(p), nil
}
func (c *capturePacketConn) Close() error                       { return nil }
func (c *capturePacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *capturePacketConn) SetDeadline(time.Time) error        { return nil }
func (c *capturePacketConn) SetReadDeadline(time.Time) error    { return nil }
func (c *capturePacketConn) SetWriteDeadline(time.Time) error   { return nil }

func TestMieruPacketConnWritePacketReleasesBufferAndUnmapsIPv4(t *testing.T) {
	capConn := &capturePacketConn{}
	pc := &mieruPacketConn{PacketConn: capConn}
	b := buf.NewSize(32)
	_, _ = b.Write([]byte("hello"))
	mapped := netip.MustParseAddr("::ffff:1.1.1.1")
	if err := pc.WritePacket(b, M.SocksaddrFrom(mapped, 53)); err != nil {
		t.Fatal(err)
	}
	if !b.IsEmpty() {
		t.Fatal("mieruPacketConn.WritePacket leaked buffer without Release")
	}
	if len(capConn.written) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(capConn.written))
	}
	// SOCKS5 UDP header: RSV(2) + FRAG(1) + ATYP(1 == IPv4=0x01) + IPv4(4) + PORT(2) + payload(5) = 15 bytes
	pkt := capConn.written[0]
	if len(pkt) != 15 || pkt[3] != 0x01 {
		t.Fatalf("expected IPv4 SOCKS5 header (ATYP=1, len=15), got ATYP=%d len=%d", pkt[3], len(pkt))
	}
}

type captureDNSRouter struct {
	adapter.DNSRouter
	lastOpts adapter.DNSQueryOptions
}

func (c *captureDNSRouter) Lookup(_ context.Context, _ string, opts adapter.DNSQueryOptions) ([]netip.Addr, error) {
	c.lastOpts = opts
	return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
}

func TestMieruDNSResolverUsesConfiguredOptions(t *testing.T) {
	router := &captureDNSRouter{}
	r := dnsResolver{router: router, options: adapter.DNSQueryOptions{DisableCache: true}}
	ips, err := r.LookupIP(context.Background(), "ip", "edge.example.com")
	if err != nil || len(ips) != 1 {
		t.Fatalf("LookupIP failed: ips=%v err=%v", ips, err)
	}
	if !router.lastOpts.DisableCache {
		t.Fatal("dnsResolver discarded configured DNSQueryOptions")
	}
}
