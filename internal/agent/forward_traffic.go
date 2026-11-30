package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/logging"
	"github.com/OboardProject/oboard-agent/internal/model"
)

const (
	forwardTrafficStateFile      = "forward-traffic-state.json"
	forwardTrafficSampleInterval = 30 * time.Second
	forwardTrafficMaxPending     = 128
	forwardTrafficNFTTableStd    = "oboard_fwd_traffic"
	forwardTrafficNFTTableHidden = "net_fwd_acct"
	forwardTrafficIPTInStd       = "OBOARD_FWD_IN"
	forwardTrafficIPTOutStd      = "OBOARD_FWD_OUT"
	forwardTrafficIPTInHidden    = "NET_FWD_IN"
	forwardTrafficIPTOutHidden   = "NET_FWD_OUT"
)

type forwardTrafficRule struct {
	ID         int64                 `json:"id"`
	ListenIP   string                `json:"listen_ip"`
	ListenPort int                   `json:"listen_port"`
	Protocol   model.ForwardProtocol `json:"protocol"`
}

type forwardTrafficCounter struct {
	Upload   int64 `json:"upload_bytes"`
	Download int64 `json:"download_bytes"`
}

type forwardTrafficLocalState struct {
	LastCounters map[int64]forwardTrafficCounter  `json:"last_counters,omitempty"`
	Pending      []model.PortForwardTrafficReport `json:"pending,omitempty"`
}

type forwardTrafficBackend interface {
	Name() string
	Sync(rules []forwardTrafficRule) error
	Read() (counters map[int64]forwardTrafficCounter, present bool, err error)
	Clear() error
}

func forwardTrafficRulesFromResolved(rules []forwardRule) []forwardTrafficRule {
	out := make([]forwardTrafficRule, 0, len(rules))
	for _, rule := range rules {
		if rule.ID == 0 || rule.ListenPort <= 0 || rule.ListenPort > 65535 {
			continue
		}
		proto := rule.Protocol
		if proto == "" {
			proto = model.ForwardProtocolTCP
		}
		out = append(out, forwardTrafficRule{
			ID:         rule.ID,
			ListenIP:   normalizeForwardListenAddress(rule.ListenIP),
			ListenPort: rule.ListenPort,
			Protocol:   proto,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].ListenPort < out[j].ListenPort
	})
	return out
}

func forwardTrafficRulesDigest(rules []forwardTrafficRule) string {
	b, err := json.Marshal(rules)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func forwardTrafficComment(id int64, direction string) string {
	return fmt.Sprintf("pf:%d:%s", id, direction)
}

func parseForwardTrafficComment(comment string) (id int64, direction string, ok bool) {
	comment = strings.TrimSpace(strings.Trim(comment, `"`))
	if !strings.HasPrefix(comment, "pf:") {
		return 0, "", false
	}
	parts := strings.Split(comment, ":")
	if len(parts) != 3 {
		return 0, "", false
	}
	if parts[2] != "up" && parts[2] != "down" {
		return 0, "", false
	}
	parsedID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || parsedID == 0 {
		return 0, "", false
	}
	return parsedID, parts[2], true
}

func forwardTrafficProtocols(proto model.ForwardProtocol) []string {
	switch proto {
	case model.ForwardProtocolUDP:
		return []string{"udp"}
	case model.ForwardProtocolTCPUDP:
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}

type forwardListenScope struct {
	addr       netip.Addr
	valid      bool
	isLoopback bool
	matchIPv4  bool
	matchIPv6  bool
	specific   bool
}

func parseForwardListenScope(raw string) forwardListenScope {
	addr, err := netip.ParseAddr(normalizeForwardListenAddress(raw))
	if err != nil {
		return forwardListenScope{matchIPv4: true}
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		if addr.Is6() {
			return forwardListenScope{addr: addr, valid: true, matchIPv4: true, matchIPv6: true}
		}
		return forwardListenScope{addr: addr, valid: true, matchIPv4: true}
	}
	return forwardListenScope{
		addr:       addr,
		valid:      true,
		isLoopback: addr.IsLoopback(),
		matchIPv4:  addr.Is4(),
		matchIPv6:  addr.Is6(),
		specific:   true,
	}
}

// ---- nftables backend ----

type nftForwardTrafficBackend struct {
	tableName string
}

func (b *nftForwardTrafficBackend) Name() string { return "nft" }

func renderNFTForwardTrafficScript(tableName string, rules []forwardTrafficRule) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "add table inet %s\n", tableName)
	fmt.Fprintf(&sb, "delete table inet %s\n", tableName)
	fmt.Fprintf(&sb, "table inet %s {\n", tableName)
	sb.WriteString("  chain input {\n")
	sb.WriteString("    type filter hook input priority 10; policy accept;\n")
	for _, rule := range rules {
		scope := parseForwardListenScope(rule.ListenIP)
		for _, proto := range forwardTrafficProtocols(rule.Protocol) {
			sb.WriteString("    ")
			if !scope.isLoopback {
				sb.WriteString(`iifname != "lo" `)
			}
			if scope.specific {
				if scope.matchIPv4 {
					fmt.Fprintf(&sb, "ip daddr %s ", scope.addr.String())
				} else if scope.matchIPv6 {
					fmt.Fprintf(&sb, "ip6 daddr %s ", scope.addr.String())
				}
			} else if scope.matchIPv4 && !scope.matchIPv6 {
				sb.WriteString("meta nfproto ipv4 ")
			}
			fmt.Fprintf(&sb, "%s dport %d counter comment %q\n", proto, rule.ListenPort, forwardTrafficComment(rule.ID, "up"))
		}
	}
	sb.WriteString("  }\n")
	sb.WriteString("  chain output {\n")
	sb.WriteString("    type filter hook output priority 10; policy accept;\n")
	for _, rule := range rules {
		scope := parseForwardListenScope(rule.ListenIP)
		for _, proto := range forwardTrafficProtocols(rule.Protocol) {
			sb.WriteString("    ")
			if !scope.isLoopback {
				sb.WriteString(`oifname != "lo" `)
			}
			if scope.specific {
				if scope.matchIPv4 {
					fmt.Fprintf(&sb, "ip saddr %s ", scope.addr.String())
				} else if scope.matchIPv6 {
					fmt.Fprintf(&sb, "ip6 saddr %s ", scope.addr.String())
				}
			} else if scope.matchIPv4 && !scope.matchIPv6 {
				sb.WriteString("meta nfproto ipv4 ")
			}
			fmt.Fprintf(&sb, "%s sport %d counter comment %q\n", proto, rule.ListenPort, forwardTrafficComment(rule.ID, "down"))
		}
	}
	sb.WriteString("  }\n")
	sb.WriteString("}\n")
	return sb.String()
}

func (b *nftForwardTrafficBackend) Sync(rules []forwardTrafficRule) error {
	if len(rules) == 0 {
		return b.Clear()
	}
	script := renderNFTForwardTrafficScript(b.tableName, rules)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #nosec G204 -- fixed nft binary with generated inet accounting script on stdin.
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft sync %s: %w (%s)", b.tableName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *nftForwardTrafficBackend) Read() (map[int64]forwardTrafficCounter, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #nosec G204 -- fixed nft command reading our dedicated inet accounting table.
	cmd := exec.CommandContext(ctx, "nft", "-j", "list", "table", "inet", b.tableName)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.ToLower(stderr.String() + " " + err.Error())
		if isNFTMissingTableError(errText) {
			return nil, false, nil
		}
		// Older nft builds without JSON support fall back to text listing.
		return b.readText()
	}
	counters, err := parseNFTJSONCounters(stdout.Bytes())
	if err != nil {
		return b.readText()
	}
	return counters, true, nil
}

func (b *nftForwardTrafficBackend) readText() (map[int64]forwardTrafficCounter, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #nosec G204 -- fixed nft command reading our dedicated inet accounting table.
	cmd := exec.CommandContext(ctx, "nft", "list", "table", "inet", b.tableName)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.ToLower(stderr.String() + " " + err.Error())
		if isNFTMissingTableError(errText) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("nft list %s: %w (%s)", b.tableName, err, strings.TrimSpace(stderr.String()))
	}
	return parseNFTTextCounters(stdout.String()), true, nil
}

func (b *nftForwardTrafficBackend) Clear() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #nosec G204 -- fixed nft command deleting our dedicated inet accounting table.
	cmd := exec.CommandContext(ctx, "nft", "delete", "table", "inet", b.tableName)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if isNFTMissingTableError(strings.ToLower(string(out) + " " + err.Error())) {
			return nil
		}
		return fmt.Errorf("nft delete %s: %w (%s)", b.tableName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isNFTMissingTableError(text string) bool {
	return strings.Contains(text, "no such file or directory") || strings.Contains(text, "does not exist")
}

func parseNFTJSONCounters(raw []byte) (map[int64]forwardTrafficCounter, error) {
	var doc struct {
		NFTables []struct {
			Rule *struct {
				Comment string `json:"comment"`
				Expr    []struct {
					Counter *struct {
						Bytes int64 `json:"bytes"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make(map[int64]forwardTrafficCounter)
	for _, entry := range doc.NFTables {
		if entry.Rule == nil {
			continue
		}
		id, dir, ok := parseForwardTrafficComment(entry.Rule.Comment)
		if !ok {
			continue
		}
		var byteCount int64
		for _, expr := range entry.Rule.Expr {
			if expr.Counter != nil && expr.Counter.Bytes > 0 {
				byteCount += expr.Counter.Bytes
			}
		}
		cur := out[id]
		if dir == "up" {
			cur.Upload += byteCount
		} else {
			cur.Download += byteCount
		}
		out[id] = cur
	}
	return out, nil
}

var nftTextCounterPattern = regexp.MustCompile(`counter packets \d+ bytes (\d+).*?comment "(pf:-?\d+:(?:up|down))"`)

func parseNFTTextCounters(text string) map[int64]forwardTrafficCounter {
	out := make(map[int64]forwardTrafficCounter)
	for _, line := range strings.Split(text, "\n") {
		matches := nftTextCounterPattern.FindStringSubmatch(line)
		if len(matches) != 3 {
			continue
		}
		byteCount, err := strconv.ParseInt(matches[1], 10, 64)
		if err != nil || byteCount < 0 {
			continue
		}
		id, dir, ok := parseForwardTrafficComment(matches[2])
		if !ok {
			continue
		}
		cur := out[id]
		if dir == "up" {
			cur.Upload += byteCount
		} else {
			cur.Download += byteCount
		}
		out[id] = cur
	}
	return out
}

// ---- iptables/ip6tables fallback backend ----

type iptablesForwardTrafficBackend struct {
	inChain  string
	outChain string
	hasIPv6  bool
}

func (b *iptablesForwardTrafficBackend) Name() string { return "iptables" }

func (b *iptablesForwardTrafficBackend) Sync(rules []forwardTrafficRule) error {
	if len(rules) == 0 {
		return b.Clear()
	}
	if err := b.syncBinary("iptables", rules, false); err != nil {
		return err
	}
	if b.hasIPv6 {
		_ = b.syncBinary("ip6tables", rules, true)
	}
	return nil
}

func (b *iptablesForwardTrafficBackend) syncBinary(bin string, rules []forwardTrafficRule, ipv6 bool) error {
	ensureChain := func(parent, chain string) error {
		_ = runCommand(3*time.Second, bin, "-N", chain)
		if err := runCommand(3*time.Second, bin, "-F", chain); err != nil {
			return err
		}
		if err := runCommand(3*time.Second, bin, "-C", parent, "-j", chain); err != nil {
			if addErr := runCommand(3*time.Second, bin, "-A", parent, "-j", chain); addErr != nil {
				return addErr
			}
		}
		return nil
	}
	if err := ensureChain("INPUT", b.inChain); err != nil {
		return err
	}
	if err := ensureChain("OUTPUT", b.outChain); err != nil {
		return err
	}
	for _, rule := range rules {
		scope := parseForwardListenScope(rule.ListenIP)
		if ipv6 && !scope.matchIPv6 {
			continue
		}
		if !ipv6 && !scope.matchIPv4 {
			continue
		}
		for _, proto := range forwardTrafficProtocols(rule.Protocol) {
			inArgs := []string{"-A", b.inChain}
			if !scope.isLoopback {
				inArgs = append(inArgs, "!", "-i", "lo")
			}
			if scope.specific {
				inArgs = append(inArgs, "-d", scope.addr.String())
			}
			inArgs = append(inArgs, "-p", proto, "--dport", strconv.Itoa(rule.ListenPort), "-m", "comment", "--comment", forwardTrafficComment(rule.ID, "up"))
			if err := runCommand(3*time.Second, bin, inArgs...); err != nil {
				return err
			}

			outArgs := []string{"-A", b.outChain}
			if !scope.isLoopback {
				outArgs = append(outArgs, "!", "-o", "lo")
			}
			if scope.specific {
				outArgs = append(outArgs, "-s", scope.addr.String())
			}
			outArgs = append(outArgs, "-p", proto, "--sport", strconv.Itoa(rule.ListenPort), "-m", "comment", "--comment", forwardTrafficComment(rule.ID, "down"))
			if err := runCommand(3*time.Second, bin, outArgs...); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *iptablesForwardTrafficBackend) Read() (map[int64]forwardTrafficCounter, bool, error) {
	out := make(map[int64]forwardTrafficCounter)
	inText, err := commandOutput(4*time.Second, "iptables", "-L", b.inChain, "-v", "-n", "-x")
	if err != nil {
		if isIPTablesMissingChainError(err.Error()) {
			return nil, false, nil
		}
		return nil, false, err
	}
	outText, err := commandOutput(4*time.Second, "iptables", "-L", b.outChain, "-v", "-n", "-x")
	if err != nil {
		if isIPTablesMissingChainError(err.Error()) {
			return nil, false, nil
		}
		return nil, false, err
	}
	mergeIPTablesCounters(out, parseIPTablesCounters(inText))
	mergeIPTablesCounters(out, parseIPTablesCounters(outText))
	if b.hasIPv6 {
		if v6In, v6Err := commandOutput(4*time.Second, "ip6tables", "-L", b.inChain, "-v", "-n", "-x"); v6Err == nil {
			mergeIPTablesCounters(out, parseIPTablesCounters(v6In))
		}
		if v6Out, v6Err := commandOutput(4*time.Second, "ip6tables", "-L", b.outChain, "-v", "-n", "-x"); v6Err == nil {
			mergeIPTablesCounters(out, parseIPTablesCounters(v6Out))
		}
	}
	return out, true, nil
}

func (b *iptablesForwardTrafficBackend) Clear() error {
	clearBinary := func(bin string) {
		for _, pair := range [][2]string{{"INPUT", b.inChain}, {"OUTPUT", b.outChain}} {
			for i := 0; i < 4; i++ {
				if runCommand(3*time.Second, bin, "-D", pair[0], "-j", pair[1]) != nil {
					break
				}
			}
			_ = runCommand(3*time.Second, bin, "-F", pair[1])
			_ = runCommand(3*time.Second, bin, "-X", pair[1])
		}
	}
	clearBinary("iptables")
	if b.hasIPv6 {
		clearBinary("ip6tables")
	}
	return nil
}

func isIPTablesMissingChainError(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "no chain/target/match") || strings.Contains(lower, "does not exist")
}

var iptablesCommentPattern = regexp.MustCompile(`/\*\s*(pf:-?\d+:(?:up|down))\s*\*/`)

func parseIPTablesCounters(text string) map[int64]forwardTrafficCounter {
	out := make(map[int64]forwardTrafficCounter)
	for _, line := range strings.Split(text, "\n") {
		matches := iptablesCommentPattern.FindStringSubmatch(line)
		if len(matches) != 2 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		byteCount, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || byteCount < 0 {
			continue
		}
		id, dir, ok := parseForwardTrafficComment(matches[1])
		if !ok {
			continue
		}
		cur := out[id]
		if dir == "up" {
			cur.Upload += byteCount
		} else {
			cur.Download += byteCount
		}
		out[id] = cur
	}
	return out
}

func mergeIPTablesCounters(dst, src map[int64]forwardTrafficCounter) {
	for id, value := range src {
		cur := dst[id]
		cur.Upload += value.Upload
		cur.Download += value.Download
		dst[id] = cur
	}
}

func cleanupAllForwardTrafficRules() {
	if runtime.GOOS != "linux" || !runningElevated() {
		return
	}
	if _, err := exec.LookPath("nft"); err == nil {
		for _, table := range []string{forwardTrafficNFTTableStd, forwardTrafficNFTTableHidden} {
			_ = (&nftForwardTrafficBackend{tableName: table}).Clear()
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		_, v6Err := exec.LookPath("ip6tables")
		hasV6 := v6Err == nil
		_ = (&iptablesForwardTrafficBackend{inChain: forwardTrafficIPTInStd, outChain: forwardTrafficIPTOutStd, hasIPv6: hasV6}).Clear()
		_ = (&iptablesForwardTrafficBackend{inChain: forwardTrafficIPTInHidden, outChain: forwardTrafficIPTOutHidden, hasIPv6: hasV6}).Clear()
	}
}

// ---- Runner integration ----

func (r *Runner) forwardTrafficBackend() forwardTrafficBackend {
	if r.forwardTrafficBackendOverride != nil {
		return r.forwardTrafficBackendOverride
	}
	if runtime.GOOS != "linux" || !runningElevated() {
		return nil
	}
	if _, err := exec.LookPath("nft"); err == nil {
		table := forwardTrafficNFTTableStd
		if r.stealthOn() {
			table = forwardTrafficNFTTableHidden
		}
		return &nftForwardTrafficBackend{tableName: table}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		inChain, outChain := forwardTrafficIPTInStd, forwardTrafficIPTOutStd
		if r.stealthOn() {
			inChain, outChain = forwardTrafficIPTInHidden, forwardTrafficIPTOutHidden
		}
		_, v6Err := exec.LookPath("ip6tables")
		return &iptablesForwardTrafficBackend{inChain: inChain, outChain: outChain, hasIPv6: v6Err == nil}
	}
	return nil
}

func (r *Runner) forwardTrafficStatePath() string {
	return r.statePath(forwardTrafficStateFile)
}

func (r *Runner) loadForwardTrafficStateLocked() {
	if r.forwardTrafficStateLoaded {
		return
	}
	r.forwardTrafficStateLoaded = true
	data, err := r.stateReadPath(r.forwardTrafficStatePath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logging.Errorf("read forward traffic state: %v", err)
		}
		return
	}
	var state forwardTrafficLocalState
	if err := json.Unmarshal(data, &state); err != nil {
		logging.Errorf("invalid forward traffic state: %v", err)
		return
	}
	r.forwardTrafficState = state
}

func (r *Runner) persistForwardTrafficStateLocked() error {
	if err := os.MkdirAll(r.stateDir(), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(r.forwardTrafficState)
	if err != nil {
		return err
	}
	return r.stateWritePath(r.forwardTrafficStatePath(), data, 0o600)
}

func newForwardTrafficReportID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (r *Runner) notifyForwardTrafficSender() {
	if r.forwardTrafficWake == nil {
		return
	}
	select {
	case r.forwardTrafficWake <- struct{}{}:
	default:
	}
}

func (r *Runner) syncForwardTrafficAccounting(rules []forwardRule) {
	backend := r.forwardTrafficBackend()
	if backend == nil {
		return
	}
	nextRules := forwardTrafficRulesFromResolved(rules)
	nextDigest := forwardTrafficRulesDigest(nextRules)

	r.forwardTrafficMu.Lock()
	defer r.forwardTrafficMu.Unlock()
	r.loadForwardTrafficStateLocked()

	// Snapshot any final bytes accumulated under the previous accounting rules
	// before clearing or rebuilding the netfilter table/chains.
	now := time.Now().UTC()
	if r.clock != nil {
		now = r.clock.Now().UTC()
	}
	if len(r.forwardTrafficRules) > 0 {
		_ = r.sampleForwardTrafficLocked(backend, now, false)
	}

	if len(nextRules) == 0 {
		if err := backend.Clear(); err != nil {
			logging.Warnf("clear forward traffic accounting (%s): %v", backend.Name(), err)
		}
		r.forwardTrafficRules = nil
		r.forwardTrafficRulesDigest = ""
		r.forwardTrafficState.LastCounters = nil
		_ = r.persistForwardTrafficStateLocked()
		return
	}

	if nextDigest != "" && nextDigest == r.forwardTrafficRulesDigest {
		if _, present, err := backend.Read(); err == nil && present {
			return
		}
	}

	if err := backend.Sync(nextRules); err != nil {
		logging.Warnf("sync forward traffic accounting (%s): %v", backend.Name(), err)
		r.forwardTrafficRules = nextRules
		r.forwardTrafficRulesDigest = ""
		return
	}
	r.forwardTrafficRules = nextRules
	r.forwardTrafficRulesDigest = nextDigest
	// Rebuilt netfilter counters start at zero.
	r.forwardTrafficState.LastCounters = make(map[int64]forwardTrafficCounter, len(nextRules))
	for _, rule := range nextRules {
		r.forwardTrafficState.LastCounters[rule.ID] = forwardTrafficCounter{}
	}
	if err := r.persistForwardTrafficStateLocked(); err != nil {
		logging.Warnf("persist forward traffic state: %v", err)
	}
}

func (r *Runner) sampleForwardTrafficLocked(backend forwardTrafficBackend, now time.Time, allowResync bool) error {
	if backend == nil || len(r.forwardTrafficRules) == 0 {
		return nil
	}
	counters, present, err := backend.Read()
	if err != nil {
		return err
	}
	if !present {
		if allowResync {
			if syncErr := backend.Sync(r.forwardTrafficRules); syncErr != nil {
				return syncErr
			}
			r.forwardTrafficState.LastCounters = make(map[int64]forwardTrafficCounter, len(r.forwardTrafficRules))
			for _, rule := range r.forwardTrafficRules {
				r.forwardTrafficState.LastCounters[rule.ID] = forwardTrafficCounter{}
			}
			_ = r.persistForwardTrafficStateLocked()
		}
		return nil
	}

	if r.forwardTrafficState.LastCounters == nil {
		r.forwardTrafficState.LastCounters = make(map[int64]forwardTrafficCounter, len(counters))
	}
	activeIDs := make(map[int64]bool, len(r.forwardTrafficRules))
	for _, rule := range r.forwardTrafficRules {
		activeIDs[rule.ID] = true
	}

	items := make([]model.PortForwardTrafficReportItem, 0, len(counters))
	for id, current := range counters {
		if !activeIDs[id] {
			continue
		}
		prev := r.forwardTrafficState.LastCounters[id]
		deltaUp := current.Upload - prev.Upload
		if current.Upload < prev.Upload {
			deltaUp = current.Upload
		}
		deltaDown := current.Download - prev.Download
		if current.Download < prev.Download {
			deltaDown = current.Download
		}
		r.forwardTrafficState.LastCounters[id] = current
		if deltaUp > 0 || deltaDown > 0 {
			items = append(items, model.PortForwardTrafficReportItem{
				PortForwardID: id,
				UploadBytes:   deltaUp,
				DownloadBytes: deltaDown,
			})
		}
	}
	if len(items) == 0 {
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].PortForwardID < items[j].PortForwardID
	})
	reportID, err := newForwardTrafficReportID()
	if err != nil {
		return err
	}
	r.forwardTrafficState.Pending = append(r.forwardTrafficState.Pending, model.PortForwardTrafficReport{
		ReportID:  reportID,
		SampledAt: now.UTC(),
		Items:     items,
	})
	coalescePendingForwardTraffic(&r.forwardTrafficState.Pending, forwardTrafficMaxPending)
	if err := r.persistForwardTrafficStateLocked(); err != nil {
		return err
	}
	r.notifyForwardTrafficSender()
	return nil
}

// coalescePendingForwardTraffic keeps the pending queue bounded during long
// Controller outages without dropping any forwarded bytes by merging the oldest
// unacknowledged reports into one aggregated batch.
func coalescePendingForwardTraffic(pending *[]model.PortForwardTrafficReport, maxPending int) {
	if maxPending < 2 || len(*pending) <= maxPending {
		return
	}
	list := *pending
	mergeCount := len(list) - maxPending + 1
	mergedByID := make(map[int64]forwardTrafficCounter)
	var latest time.Time
	for i := 0; i < mergeCount; i++ {
		if list[i].SampledAt.After(latest) {
			latest = list[i].SampledAt
		}
		for _, item := range list[i].Items {
			cur := mergedByID[item.PortForwardID]
			cur.Upload += item.UploadBytes
			cur.Download += item.DownloadBytes
			mergedByID[item.PortForwardID] = cur
		}
	}
	items := make([]model.PortForwardTrafficReportItem, 0, len(mergedByID))
	for id, counter := range mergedByID {
		if counter.Upload > 0 || counter.Download > 0 {
			items = append(items, model.PortForwardTrafficReportItem{
				PortForwardID: id,
				UploadBytes:   counter.Upload,
				DownloadBytes: counter.Download,
			})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].PortForwardID < items[j].PortForwardID })
	reportID, err := newForwardTrafficReportID()
	if err != nil {
		reportID = list[0].ReportID
	}
	merged := model.PortForwardTrafficReport{
		ReportID:  reportID,
		SampledAt: latest,
		Items:     items,
	}
	next := make([]model.PortForwardTrafficReport, 0, maxPending)
	next = append(next, merged)
	next = append(next, list[mergeCount:]...)
	*pending = next
}

func (r *Runner) sampleAndFlushForwardTraffic(ctx context.Context) error {
	backend := r.forwardTrafficBackend()
	now := time.Now().UTC()
	if r.clock != nil {
		now = r.clock.Now().UTC()
	}
	if backend != nil {
		r.forwardTrafficMu.Lock()
		r.loadForwardTrafficStateLocked()
		err := r.sampleForwardTrafficLocked(backend, now, true)
		r.forwardTrafficMu.Unlock()
		if err != nil {
			return err
		}
	}
	return r.flushPendingForwardTraffic(ctx)
}

func (r *Runner) flushPendingForwardTraffic(ctx context.Context) error {
	for {
		r.forwardTrafficMu.Lock()
		r.loadForwardTrafficStateLocked()
		if len(r.forwardTrafficState.Pending) == 0 {
			r.forwardTrafficMu.Unlock()
			return nil
		}
		report := r.forwardTrafficState.Pending[0]
		r.forwardTrafficMu.Unlock()

		var resp model.PortForwardTrafficReportResponse
		if err := r.postControllerJSON(ctx, "/api/v1/agent/port-forward-traffic", report, &resp, true); err != nil {
			return err
		}

		r.forwardTrafficMu.Lock()
		if len(r.forwardTrafficState.Pending) > 0 && r.forwardTrafficState.Pending[0].ReportID == report.ReportID {
			r.forwardTrafficState.Pending = append([]model.PortForwardTrafficReport(nil), r.forwardTrafficState.Pending[1:]...)
			_ = r.persistForwardTrafficStateLocked()
		}
		r.forwardTrafficMu.Unlock()
	}
}

func (r *Runner) startForwardTrafficLoop(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(forwardTrafficSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := r.sampleAndFlushForwardTraffic(ctx); err != nil && !errors.Is(err, context.Canceled) {
					logging.Warnf("forward traffic report: %v", err)
				}
			case <-r.forwardTrafficWake:
				if err := r.flushPendingForwardTraffic(ctx); err != nil && !errors.Is(err, context.Canceled) {
					logging.Warnf("forward traffic flush: %v", err)
				}
			}
		}
	}()
}
