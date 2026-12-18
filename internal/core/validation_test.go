package core

import (
	"strings"
	"testing"

	"github.com/OboardProject/oboard-agent/internal/model"
)

func TestValidateSafeHostAndInterface(t *testing.T) {
	for _, host := range []string{"203.0.113.10", "example.com", "2001:db8::1", "[2001:db8::1]"} {
		if err := ValidateSafeHost(host); err != nil {
			t.Fatalf("safe host %q rejected: %v", host, err)
		}
	}
	for _, host := range []string{"-oProxyCommand=evil", "user@host", "https://evil", "host/path", "host port"} {
		if err := ValidateSafeHost(host); err == nil {
			t.Fatalf("unsafe host %q accepted", host)
		}
	}
	if err := ValidateNetworkInterfaceName("eth0.100"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateNetworkInterfaceName("eth0;id"); err == nil {
		t.Fatal("unsafe interface name accepted")
	}
}

func TestValidateDNSCandidatesAcceptsCustomIntranetResolvers(t *testing.T) {
	for _, server := range []string{"10.10.10.10", "127.0.0.53", "100.100.2.136", "fd00::53"} {
		if err := ValidateDNSCandidates([]model.DNSCandidate{{Transport: model.DNSTransportUDP, Server: server, Port: 53}}); err != nil {
			t.Fatalf("%s: %v", server, err)
		}
	}
	for _, server := range []string{"0.0.0.0", "::", "224.0.0.251"} {
		err := ValidateDNSCandidates([]model.DNSCandidate{{Transport: model.DNSTransportUDP, Server: server, Port: 53}})
		if err == nil || !strings.Contains(err.Error(), "unicast") {
			t.Fatalf("%s: error = %v", server, err)
		}
	}
}

func TestValidateDNSCandidatesAllowsAtSignInDoHPath(t *testing.T) {
	err := ValidateDNSCandidates([]model.DNSCandidate{{
		Tag:       "novaxns",
		Transport: model.DNSTransportDoH,
		Server:    "global.novaxns.one",
		Port:      443,
		Path:      "/@hockey2168/dns-query",
		TLSName:   "global.novaxns.one",
	}})
	if err != nil {
		t.Fatalf("custom DoH path rejected: %v", err)
	}
}

func TestValidateTunnelConfigRejectsUnsafeValues(t *testing.T) {
	err := ValidateTunnelConfig(model.Tunnel{Type: model.TunnelTypeSSH, ConfigJSON: `{"user":"root","extra_args":["-o","ProxyCommand=sh -c id"]}`})
	if err == nil || !strings.Contains(err.Error(), "extra_args") {
		t.Fatalf("expected extra_args validation error, got %v", err)
	}
	err = ValidateTunnelConfig(model.Tunnel{Type: model.TunnelTypeWireGuard, ConfigJSON: `{"private_key":"k","peer_public_key":"p","allowed_ips":["not-cidr"]}`})
	if err == nil || !strings.Contains(err.Error(), "not an IP/CIDR") {
		t.Fatalf("expected CIDR validation error, got %v", err)
	}
	for _, validMTU := range []string{`{"private_key":"k","peer_public_key":"p"}`, `{"private_key":"k","peer_public_key":"p","mtu":1280}`, `{"private_key":"k","peer_public_key":"p","mtu":1420}`, `{"private_key":"k","peer_public_key":"p","mtu":9000}`} {
		if err := ValidateTunnelConfig(model.Tunnel{Type: model.TunnelTypeWireGuard, ConfigJSON: validMTU}); err != nil {
			t.Fatalf("valid wireguard MTU config %s rejected: %v", validMTU, err)
		}
	}
	for _, invalidMTU := range []string{`{"private_key":"k","peer_public_key":"p","mtu":1279}`, `{"private_key":"k","peer_public_key":"p","mtu":-1}`, `{"private_key":"k","peer_public_key":"p","mtu":9001}`} {
		if err := ValidateTunnelConfig(model.Tunnel{Type: model.TunnelTypeWireGuard, ConfigJSON: invalidMTU}); err == nil || !strings.Contains(err.Error(), "mtu") {
			t.Fatalf("invalid wireguard MTU config %s error = %v", invalidMTU, err)
		}
	}
}

func FuzzValidateTunnelConfig(f *testing.F) {
	f.Add("ssh", `{"user":"oboard"}`)
	f.Add("wireguard", `{"private_key":"k","peer_public_key":"p","allowed_ips":["10.0.0.0/24"]}`)
	f.Fuzz(func(t *testing.T, tunnelType, configJSON string) {
		if len(configJSON) > 1<<16 {
			t.Skip()
		}
		_ = ValidateTunnelConfig(model.Tunnel{Type: model.TunnelType(tunnelType), ConfigJSON: configJSON})
	})
}
