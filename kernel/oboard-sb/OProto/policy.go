// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// TargetRule matches a canonical OProto destination (IPv4, IPv6, or ASCII DNS host + port).
type TargetRule struct {
	raw        string
	anyHost    bool
	exactIP    netip.Addr
	prefix     netip.Prefix
	exactHost  string
	suffixHost string // normalized without leading "*." (matches "example.com" and "*.example.com" when suffixWildcard)
	minPort    uint16
	maxPort    uint16
	isExactIP  bool
}

// ParseTargetRule parses a destination rule:
//   - exact target: "127.0.0.1:8080", "[::1]:8080", "api.example.com:443"
//   - CIDR with port/range/wildcard: "10.0.0.0/8:443", "192.0.2.0/24:8000-8999", "0.0.0.0/0:*", "::/0:*"
//   - domain or wildcard domain with port/range/wildcard: "example.com:*", "*.example.com:443", "*.example.com:80-443"
//   - global dynamic wildcard: "*", "*:*", "*:443", "*:8000-8999"
func ParseTargetRule(raw string) (TargetRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 300 {
		return TargetRule{}, errors.New("invalid OProto target rule")
	}
	if s == "*" {
		return TargetRule{raw: "*:*", anyHost: true, minPort: 1, maxPort: 65535}, nil
	}
	hostPart, portPart, err := splitRuleHostPort(s)
	if err != nil {
		return TargetRule{}, err
	}
	minPort, maxPort, err := parseRulePorts(portPart)
	if err != nil {
		return TargetRule{}, err
	}
	rule := TargetRule{raw: s, minPort: minPort, maxPort: maxPort}
	if hostPart == "*" {
		rule.anyHost = true
		return rule, nil
	}
	if strings.Contains(hostPart, "/") {
		prefix, err := netip.ParsePrefix(hostPart)
		if err != nil || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() {
			return TargetRule{}, fmt.Errorf("invalid OProto CIDR target rule %q", raw)
		}
		rule.prefix = prefix.Masked()
		return rule, nil
	}
	if ip, err := netip.ParseAddr(hostPart); err == nil {
		if ip.Zone() != "" {
			return TargetRule{}, fmt.Errorf("invalid OProto IP target rule %q", raw)
		}
		rule.exactIP = ip.Unmap()
		rule.isExactIP = minPort == maxPort
		return rule, nil
	}
	hostPart = strings.ToLower(hostPart)
	if strings.HasPrefix(hostPart, "*.") {
		base := hostPart[2:]
		if !validASCIIHost(base) {
			return TargetRule{}, fmt.Errorf("invalid OProto wildcard domain rule %q", raw)
		}
		rule.suffixHost = base
		return rule, nil
	}
	if !validASCIIHost(hostPart) {
		return TargetRule{}, fmt.Errorf("invalid OProto domain target rule %q", raw)
	}
	rule.exactHost = hostPart
	return rule, nil
}

func splitRuleHostPort(s string) (string, string, error) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end <= 1 || end+2 > len(s) || s[end+1] != ':' {
			return "", "", errors.New("invalid bracketed OProto target rule")
		}
		return s[1:end], s[end+2:], nil
	}
	// Handle IPv6 CIDR like "::/0:*" or "2001:db8::/32:443" where multiple colons precede the slash.
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		rest := s[slash+1:]
		colon := strings.IndexByte(rest, ':')
		if colon < 0 {
			return "", "", errors.New("OProto CIDR target rule requires a port specification")
		}
		return s[:slash+1+colon], rest[colon+1:], nil
	}
	colon := strings.LastIndexByte(s, ':')
	if colon <= 0 || strings.Count(s[:colon], ":") > 0 {
		return "", "", errors.New("invalid OProto target rule host:port")
	}
	return s[:colon], s[colon+1:], nil
}

func parseRulePorts(s string) (uint16, uint16, error) {
	if s == "*" {
		return 1, 65535, nil
	}
	if left, right, ok := strings.Cut(s, "-"); ok {
		a, e1 := strconv.ParseUint(left, 10, 16)
		b, e2 := strconv.ParseUint(right, 10, 16)
		if e1 != nil || e2 != nil || a == 0 || b == 0 || a > b {
			return 0, 0, errors.New("invalid OProto target port range")
		}
		return uint16(a), uint16(b), nil
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return 0, 0, errors.New("invalid OProto target port")
	}
	return uint16(p), uint16(p), nil
}

func validASCIIHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func isPrivateOrRestrictedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	// RFC 6598 CGNAT 100.64.0.0/10
	if ip.Is4() {
		a := ip.As4()
		if a[0] == 100 && a[1] >= 64 && a[1] <= 127 {
			return true
		}
		if a[0] == 0 {
			return true
		}
	}
	return false
}

func (r TargetRule) match(host string, ip netip.Addr, isIP bool, port uint16, allowPrivate bool) bool {
	if port < r.minPort || port > r.maxPort {
		return false
	}
	if r.anyHost {
		if isIP && !allowPrivate && isPrivateOrRestrictedIP(ip) {
			return false
		}
		return true
	}
	if r.exactIP.IsValid() {
		return isIP && ip == r.exactIP
	}
	if r.prefix.IsValid() {
		if !isIP || !r.prefix.Contains(ip) {
			return false
		}
		// Broad prefixes like 0.0.0.0/0 or ::/0 still respect AllowPrivate.
		if r.prefix.Bits() == 0 && !allowPrivate && isPrivateOrRestrictedIP(ip) {
			return false
		}
		return true
	}
	if isIP {
		return false
	}
	if r.exactHost != "" {
		return host == r.exactHost
	}
	if r.suffixHost != "" {
		return host == r.suffixHost || strings.HasSuffix(host, "."+r.suffixHost)
	}
	return false
}

// TargetPolicy evaluates multi-target allow/deny destination authorization for a route.
type TargetPolicy struct {
	Allow        []TargetRule
	Deny         []TargetRule
	AllowPrivate bool
	AllowTCP     bool
	AllowUDP     bool
	RouteTag     string
	ExpiresAt    int64
}

// RoutePolicyEntry defines an authorized (route_id, grant_ref) entry on a peer link.
type RoutePolicyEntry struct {
	Route        uint64   `json:"route_id"`
	Grant        uint64   `json:"grant_ref"`
	RouteTag     string   `json:"route_tag,omitempty"`
	Target       string   `json:"target,omitempty"`
	Targets      []string `json:"targets,omitempty"`
	DenyTargets  []string `json:"deny_targets,omitempty"`
	AllowPrivate bool     `json:"allow_private,omitempty"`
	AllowTCP     *bool    `json:"allow_tcp,omitempty"`
	AllowUDP     *bool    `json:"allow_udp,omitempty"`
	ExpiresAt    int64    `json:"expires_at,omitempty"`
}

func compileTargetPolicy(target string, targets, denyTargets []string, allowPrivate bool, allowTCP, allowUDP *bool, routeTag string, expiresAt int64) (TargetPolicy, error) {
	var rawAllow []string
	if strings.TrimSpace(target) != "" {
		rawAllow = append(rawAllow, strings.TrimSpace(target))
	}
	for _, item := range targets {
		if s := strings.TrimSpace(item); s != "" {
			rawAllow = append(rawAllow, s)
		}
	}
	if len(rawAllow) == 0 {
		return TargetPolicy{}, errors.New("OProto policy requires target or targets")
	}
	p := TargetPolicy{
		Allow:        make([]TargetRule, 0, len(rawAllow)),
		Deny:         make([]TargetRule, 0, len(denyTargets)),
		AllowPrivate: allowPrivate,
		AllowTCP:     allowTCP == nil || *allowTCP,
		AllowUDP:     allowUDP == nil || *allowUDP,
		RouteTag:     strings.TrimSpace(routeTag),
		ExpiresAt:    expiresAt,
	}
	if !p.AllowTCP && !p.AllowUDP {
		return TargetPolicy{}, errors.New("OProto policy must permit TCP or UDP")
	}
	for _, raw := range rawAllow {
		rule, err := ParseTargetRule(raw)
		if err != nil {
			return TargetPolicy{}, err
		}
		p.Allow = append(p.Allow, rule)
	}
	for _, raw := range denyTargets {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		rule, err := ParseTargetRule(s)
		if err != nil {
			return TargetPolicy{}, err
		}
		p.Deny = append(p.Deny, rule)
	}
	return p, nil
}

// AllowRequest checks whether a canonical OProto target and flow kind are authorized by this policy.
func (p TargetPolicy) AllowRequest(target string, isDatagram bool) bool {
	if isDatagram && !p.AllowUDP || !isDatagram && !p.AllowTCP {
		return false
	}
	if p.ExpiresAt > 0 && time.Now().Unix() > p.ExpiresAt {
		return false
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	portNum, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || portNum == 0 {
		return false
	}
	port := uint16(portNum)
	ip, ipErr := netip.ParseAddr(host)
	isIP := ipErr == nil && ip.Zone() == ""
	if isIP {
		ip = ip.Unmap()
	} else {
		host = strings.ToLower(host)
	}
	for _, rule := range p.Deny {
		if rule.match(host, ip, isIP, port, true) {
			return false
		}
	}
	for _, rule := range p.Allow {
		if rule.match(host, ip, isIP, port, p.AllowPrivate) {
			return true
		}
	}
	return false
}
