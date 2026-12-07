package restrictedtarget

import (
	"net/netip"
	"testing"
)

func TestPublicAddressBoundary(t *testing.T) {
	publicAddrs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"::ffff:93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, raw := range publicAddrs {
		if !Public(netip.MustParseAddr(raw)) {
			t.Errorf("expected %s to be public", raw)
		}
	}

	nonPublic := []string{
		"0.0.0.0",
		"0.0.0.1",
		"10.0.0.1",
		"100.64.0.1",
		"100.96.0.1",
		"::ffff:100.96.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.88.99.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"::",
		"::1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"2001:2::1",
		"2001:10::1",
		"2001:db8::1",
	}
	for _, raw := range nonPublic {
		if Public(netip.MustParseAddr(raw)) {
			t.Errorf("expected %s to be rejected as non-public", raw)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("expected invalid Addr to be rejected")
	}
}
