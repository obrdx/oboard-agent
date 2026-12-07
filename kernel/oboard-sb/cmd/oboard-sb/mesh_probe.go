package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/minibox"
	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/redact"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	badjson "github.com/sagernet/sing/common/json"
)

const (
	meshProbeOutboundTag = "mesh-probe"
	defaultMeshProbeCIDR = "100.96.0.0/12"
)

var (
	errInvalidMeshProbeRequest = errors.New("invalid mesh probe request")
	errInvalidMeshProbeAddress = errors.New("mesh probe target address is outside the declared mesh CIDR")
)

type meshOutboundProbeRequest struct {
	MeshCIDR string         `json:"mesh_cidr"`
	Outbound map[string]any `json:"outbound"`
}

type meshOutboundProbeResponse struct {
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	ExitIP    string `json:"exit_ip,omitempty"`
}

func newMeshOutboundProbeHandler(clock *minibox.RuntimeClock, sources ...[]string) http.Handler {
	probeSources := outboundEgressSources
	if len(sources) > 0 && len(sources[0]) > 0 {
		probeSources = sources[0]
	}
	sem := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			http.Error(w, "probe busy", http.StatusConflict)
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Second))
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		var req meshOutboundProbeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, errInvalidMeshProbeRequest.Error(), http.StatusBadRequest)
			return
		}
		prefix, err := parseAllowedMeshPrefix(req.MeshCIDR)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateMeshProbeOutbound(req.Outbound, prefix); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		started := time.Now()
		exitIP, err := probeMeshOutbound(ctx, req.Outbound, probeSources, clock)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		latencyMS := time.Since(started).Milliseconds()
		if latencyMS < 1 {
			latencyMS = 1
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(meshOutboundProbeResponse{
			OK:        true,
			LatencyMS: latencyMS,
			ExitIP:    exitIP,
		})
	})
}

func parseAllowedMeshPrefix(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = defaultMeshProbeCIDR
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil || !prefix.IsValid() {
		return netip.Prefix{}, errInvalidMeshProbeRequest
	}
	prefix = prefix.Masked()
	addr := prefix.Addr().Unmap()
	if addr.Is4() {
		if prefix.Bits() < 8 || prefix.Bits() > 32 {
			return netip.Prefix{}, errInvalidMeshProbeRequest
		}
	} else {
		if prefix.Bits() < 48 || prefix.Bits() > 128 {
			return netip.Prefix{}, errInvalidMeshProbeRequest
		}
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return netip.Prefix{}, errInvalidMeshProbeRequest
	}
	return prefix, nil
}

func validateMeshProbeOutbound(outbound map[string]any, prefix netip.Prefix) error {
	if outbound == nil {
		return errInvalidMeshProbeRequest
	}
	switch outbound["type"] {
	case "shadowsocks", "vless", "mieru", "socks", "hysteria2", "anytls", "snell", "http", "trojan", "vmess", "tuic", "oproto":
		if _, exists := outbound["peers"]; exists {
			return errInvalidMeshProbeRequest
		}
	default:
		return errInvalidMeshProbeRequest
	}
	if outbound["tag"] != meshProbeOutboundTag {
		return errInvalidMeshProbeRequest
	}
	host := strings.TrimSpace(probeServer(outbound))
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return errInvalidMeshProbeAddress
	}
	addr = addr.Unmap()
	if !prefix.Contains(addr) || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return errInvalidMeshProbeAddress
	}
	port, hasPort := outbound["server_port"].(float64)
	portRange, _ := outbound["port_range"].(string)
	if hasPort {
		if port < 1 || port > 65535 || port != float64(int(port)) {
			return errInvalidMeshProbeRequest
		}
	} else if outbound["type"] != "mieru" || strings.TrimSpace(portRange) == "" {
		return errInvalidMeshProbeRequest
	}
	for _, key := range []string{"detour", "routing_mark", "domain_resolver", "netns"} {
		if _, exists := outbound[key]; exists {
			return errInvalidMeshProbeRequest
		}
	}
	if rawIface, exists := outbound["bind_interface"]; exists {
		iface, ok := rawIface.(string)
		if !ok || !validMeshInterfaceName(iface) {
			return errInvalidMeshProbeRequest
		}
	}
	for _, key := range []string{"inet4_bind_address", "inet6_bind_address"} {
		if rawBind, exists := outbound[key]; exists {
			bindStr, ok := rawBind.(string)
			if !ok {
				return errInvalidMeshProbeRequest
			}
			bindAddr, err := netip.ParseAddr(strings.TrimSpace(bindStr))
			if err != nil || !prefix.Contains(bindAddr.Unmap()) {
				return errInvalidMeshProbeAddress
			}
		}
	}
	if probeContainsFileReference(outbound) {
		return errInvalidMeshProbeRequest
	}
	return nil
}

func validMeshInterfaceName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 32 {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func probeMeshOutbound(ctx context.Context, outbound map[string]any, sources []string, clock *minibox.RuntimeClock) (string, error) {
	if clock == nil {
		clock = minibox.NewRuntimeClock()
	}
	boxCtx := minibox.Context(ctx, clock)
	encoded, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": []any{outbound},
	})
	if err != nil {
		return "", errors.New("invalid proxy configuration")
	}
	opts, err := badjson.UnmarshalExtendedContext[option.Options](boxCtx, encoded)
	if err != nil {
		return "", errors.New("invalid proxy configuration")
	}
	instance, err := box.New(box.Options{Context: boxCtx, Options: opts})
	if err != nil {
		return "", errors.New("mesh probe initialization failed")
	}
	defer instance.Close()
	if err := instance.Start(); err != nil {
		return "", errors.New("mesh probe start failed")
	}
	dialer, ok := instance.Outbound().Outbound(meshProbeOutboundTag)
	if !ok {
		return "", errors.New("mesh probe outbound unavailable")
	}
	exitIP, err := probeOutboundEgressIP(ctx, dialer, sources, clock.Now)
	if err != nil {
		return "", formatMeshProbeError(err)
	}
	return exitIP, nil
}

func formatMeshProbeError(err error) error {
	msg := strings.TrimSpace(redact.Text(err.Error()))
	if len(msg) > 160 {
		cut := 160
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = strings.TrimSpace(msg[:cut])
	}
	if msg == "" {
		return errors.New("mesh protocol verification failed")
	}
	return fmt.Errorf("mesh protocol verification failed: %s", msg)
}
