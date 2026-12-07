// SPDX-License-Identifier: GPL-3.0-or-later

package sourceprefix

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func TestParsePrefixCanonicalizesNetwork(t *testing.T) {
	prefix, err := parsePrefix(" 2401:b60:3c:6b::a/64 ")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := prefix.String(), "2401:b60:3c:6b::/64"; got != want {
		t.Fatalf("prefix = %q, want %q", got, want)
	}
}

func TestSelectSourceFromAddresses(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:2::/64")
	addresses := []netip.Addr{
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("2001:db8:3::1"),
		netip.MustParseAddr("2001:db8:2::20"),
		netip.MustParseAddr("2001:db8:2::10"),
	}
	got, err := selectSourceFromAddresses(prefix, addresses)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("2001:db8:2::10"); got != want {
		t.Fatalf("source = %s, want %s", got, want)
	}
}

func TestSelectSourceFailsClosedWithoutMatch(t *testing.T) {
	_, err := selectSourceFromAddresses(
		netip.MustParsePrefix("198.51.100.0/24"),
		[]netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("127.0.0.1")},
	)
	if err == nil || !strings.Contains(err.Error(), "no active global-unicast address") {
		t.Fatalf("expected no-match error, got %v", err)
	}
}

type stubDNSRouter struct {
	adapter.DNSRouter
	answers []netip.Addr
}

func (s *stubDNSRouter) Lookup(_ context.Context, _ string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return s.answers, nil
}

func TestSourcePrefixRestrictedSSHEnforcesPublicAndUnmapsIPv4Mapped(t *testing.T) {
	o := &Outbound{
		prefix:    netip.MustParsePrefix("93.184.216.0/24"),
		dnsRouter: &stubDNSRouter{answers: []netip.Addr{netip.MustParseAddr("100.96.0.1")}},
	}
	sshCtx := adapter.WithContext(context.Background(), &adapter.InboundContext{InboundType: "ssh"})
	if _, err := o.resolve(sshCtx, M.Socksaddr{Fqdn: "mesh.internal", Port: 443}); err == nil {
		t.Fatal("restricted SSH accepted CGNAT/CF-Mesh DNS answer through source-prefix")
	}
	if _, err := o.resolve(sshCtx, M.SocksaddrFrom(netip.MustParseAddr("::ffff:100.96.0.1"), 443)); err == nil {
		t.Fatal("restricted SSH accepted IPv4-mapped CGNAT literal through source-prefix")
	}
	addrs, err := o.resolve(sshCtx, M.SocksaddrFrom(netip.MustParseAddr("::ffff:1.1.1.1"), 443))
	if err != nil || len(addrs) != 1 || !addrs[0].Is4() || addrs[0].String() != "1.1.1.1" {
		t.Fatalf("expected unmapped IPv4 literal 1.1.1.1, got addrs=%v err=%v", addrs, err)
	}
}
