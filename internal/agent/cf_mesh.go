package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/model"
	"github.com/OboardProject/oboard-agent/internal/redact"
)

const (
	cfMeshDefaultCIDR       = "100.96.0.0/12"
	cfMeshStateFilename     = "cf-mesh.json"
	cfMeshHealthCacheTTL    = 30 * time.Second
	cfMeshFailClosedMetric  = "9999"
	cfMeshDefaultInterface  = "CloudflareWARP"
	cfMeshGPGKeyURL         = "https://pkg.cloudflareclient.com/pubkey.gpg"
	cfMeshRPMRepoURL        = "https://pkg.cloudflareclient.com/cloudflare-warp-ascii.repo"
	cfMeshRPMBetaRepoURL    = "https://pkg.cloudflareclient.com/cloudflare-warp-ascii-beta.repo"
	cfMeshAPTKeyringPath    = "/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg"
	cfMeshAPTSourcesPath    = "/etc/apt/sources.list.d/cloudflare-client.list"
	cfMeshRPMRepoPath       = "/etc/yum.repos.d/cloudflare-warp.repo"
	cfMeshMemoryGuardDir    = "/etc/systemd/system/warp-svc.service.d"
	cfMeshMemoryGuardPath   = "/etc/systemd/system/warp-svc.service.d/oboard-memory-guard.conf"
	cfMeshMemoryLimitMinMB  = 128
	cfMeshMemoryLimitMaxMB  = 8192
	cfMeshPublicProbeIPv4   = "8.8.8.8"
	cfMeshPublicProbeIPv6   = "2001:4860:4860::8888"
	cfMeshMaxErrorLen       = 512
)

func normalizeCFMeshChannel(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", model.CFMeshChannelStable:
		return model.CFMeshChannelStable, nil
	case model.CFMeshChannelBeta:
		return model.CFMeshChannelBeta, nil
	default:
		return "", fmt.Errorf("不支持的 Cloudflare 客户端通道 %q（仅支持 stable 或 beta）", strings.TrimSpace(raw))
	}
}

func validateCFMeshMemoryLimitMB(limitMB int) error {
	if limitMB == 0 {
		return nil
	}
	if limitMB < cfMeshMemoryLimitMinMB || limitMB > cfMeshMemoryLimitMaxMB {
		return fmt.Errorf("warp-svc 内存上限须为 0（关闭）或 %d-%d MiB", cfMeshMemoryLimitMinMB, cfMeshMemoryLimitMaxMB)
	}
	return nil
}

func validPackageVersion(ver string) bool {
	ver = strings.TrimSpace(ver)
	if ver == "" || len(ver) > 96 || ver == "(none)" {
		return false
	}
	for _, r := range ver {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			r == '.' || r == '+' || r == '-' || r == '~' || r == ':' {
			continue
		}
		return false
	}
	return true
}

func renderWarpMemoryGuardDropIn(limitMB int) string {
	highMB := (limitMB * 80) / 100
	if highMB < 64 {
		highMB = 64
	}
	swapMaxMB := limitMB / 4
	if swapMaxMB > 64 {
		swapMaxMB = 64
	}
	if swapMaxMB < 16 {
		swapMaxMB = 16
	}
	return fmt.Sprintf(`# Managed by OBoard CF Mesh memory guard
[Service]
MemoryAccounting=yes
MemoryHigh=%dM
MemoryMax=%dM
MemorySwapMax=%dM
OOMPolicy=kill
Restart=always
RestartSec=3
`, highMB, limitMB, swapMaxMB)
}

func parseProcStatusMemory(content string) (memBytes, rssBytes, swapBytes int64) {
	var rssAnonBytes int64
	for _, line := range strings.Split(content, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		fields := strings.Fields(parts[1])
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || kb < 0 {
			continue
		}
		bytesVal := kb * 1024
		switch key {
		case "RssAnon":
			rssAnonBytes = bytesVal
		case "VmRSS":
			rssBytes = bytesVal
		case "VmSwap":
			swapBytes = bytesVal
		}
	}
	if rssAnonBytes > 0 {
		memBytes = rssAnonBytes + swapBytes
	} else if rssBytes > 0 {
		memBytes = rssBytes + swapBytes
	}
	return memBytes, rssBytes, swapBytes
}

func (r *Runner) detectCFMeshClientChannel() string {
	if raw, err := os.ReadFile(r.cfMeshFSPath(cfMeshAPTSourcesPath)); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "deb ") {
				continue
			}
			fields := strings.Fields(trimmed)
			for _, f := range fields[1:] {
				switch f {
				case "beta":
					return model.CFMeshChannelBeta
				case "main":
					return model.CFMeshChannelStable
				}
			}
		}
	}
	if raw, err := os.ReadFile(r.cfMeshFSPath(cfMeshRPMRepoPath)); err == nil {
		lower := strings.ToLower(string(raw))
		if strings.Contains(lower, "rpm-beta") || strings.Contains(lower, "[cloudflare-warp-beta]") {
			return model.CFMeshChannelBeta
		}
		if strings.Contains(lower, "pkg.cloudflareclient.com") {
			return model.CFMeshChannelStable
		}
	}
	return ""
}

func (r *Runner) detectWarpMemoryLimitMB() int {
	raw, err := os.ReadFile(r.cfMeshFSPath(cfMeshMemoryGuardPath))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "MemoryMax=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(trimmed, "MemoryMax="))
		if strings.HasSuffix(val, "M") || strings.HasSuffix(val, "m") {
			if n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSuffix(val, "M"), "m")); err == nil && n > 0 {
				return n
			}
		}
		if strings.HasSuffix(val, "G") || strings.HasSuffix(val, "g") {
			if n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSuffix(val, "G"), "g")); err == nil && n > 0 {
				return n * 1024
			}
		}
	}
	return 0
}

func (r *Runner) detectWarpMemoryStats(ctx context.Context) (memBytes, rssBytes, swapBytes int64) {
	out, err := r.runCFMeshCommand(ctx, "systemctl", "show", "-p", "MainPID", "--value", "warp-svc")
	if err != nil {
		return 0, 0, 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || pid <= 0 {
		return 0, 0, 0
	}
	raw, err := os.ReadFile(r.cfMeshFSPath(fmt.Sprintf("/proc/%d/status", pid)))
	if err != nil {
		return 0, 0, 0
	}
	return parseProcStatusMemory(string(raw))
}

func (r *Runner) applyWarpMemoryGuard(ctx context.Context, limitMB int) (bool, error) {
	if err := validateCFMeshMemoryLimitMB(limitMB); err != nil {
		return false, err
	}
	guardPath := r.cfMeshFSPath(cfMeshMemoryGuardPath)
	if limitMB == 0 {
		if _, err := os.Stat(guardPath); errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err := os.Remove(guardPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("移除 warp-svc 内存保护配置失败: %w", err)
		}
		_ = os.Remove(r.cfMeshFSPath(cfMeshMemoryGuardDir))
		if out, err := r.runCFMeshCommand(ctx, "systemctl", "daemon-reload"); err != nil {
			return true, fmt.Errorf("systemctl daemon-reload 失败: %v (%s)", err, boundedCFMeshError(out))
		}
		return true, nil
	}
	desired := renderWarpMemoryGuardDropIn(limitMB)
	if existing, err := os.ReadFile(guardPath); err == nil && string(existing) == desired {
		return false, nil
	}
	if err := writeRootUnitFileAtomic(guardPath, desired); err != nil {
		return false, fmt.Errorf("写入 warp-svc 内存保护配置失败: %w", err)
	}
	if out, err := r.runCFMeshCommand(ctx, "systemctl", "daemon-reload"); err != nil {
		return true, fmt.Errorf("systemctl daemon-reload 失败: %v (%s)", err, boundedCFMeshError(out))
	}
	return true, nil
}

type cfMeshCommandRunner func(ctx context.Context, name string, args ...string) (string, error)

type cfMeshDependencyError struct {
	Missing []string
	Err     error
}

type cfMeshTypedError struct {
	Code                string
	Retryable           bool
	MissingDependencies []string
	Err                 error
}

func (e *cfMeshTypedError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *cfMeshTypedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func (e *cfMeshDependencyError) Error() string {
	if e == nil {
		return ""
	}
	if len(e.Missing) > 0 && e.Err != nil {
		return fmt.Sprintf("缺少必要系统依赖（%s）: %v", strings.Join(e.Missing, ", "), e.Err)
	}
	if len(e.Missing) > 0 {
		return fmt.Sprintf("缺少必要系统依赖（%s）", strings.Join(e.Missing, ", "))
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "缺少必要系统依赖"
}

func (e *cfMeshDependencyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type cfMeshLocalState struct {
	NetworkID        int64  `json:"network_id"`
	Organization     string `json:"organization"`
	CFNodeID         string `json:"cf_node_id"`
	MeshCIDR         string `json:"mesh_cidr"`
	ConfigGeneration int64  `json:"config_generation"`
	DesiredDisabled  bool   `json:"desired_disabled,omitempty"`
	ManagedAt        string `json:"managed_at"`
}

func (r *Runner) runCFMeshCommand(ctx context.Context, name string, args ...string) (string, error) {
	if r.cfMeshExec != nil {
		return r.cfMeshExec(ctx, name, args...)
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		timeout := 30 * time.Second
		if name == "apt-get" || name == "dnf" || name == "yum" {
			timeout = 180 * time.Second
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if name == "apt-get" {
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (r *Runner) cfMeshHasBinary(name string) bool {
	if r.cfMeshLookPath != nil {
		return r.cfMeshLookPath(name)
	}
	_, err := exec.LookPath(name)
	return err == nil
}

func (r *Runner) cfMeshFSPath(absPath string) string {
	if strings.TrimSpace(r.cfMeshRootDir) == "" {
		return absPath
	}
	return filepath.Join(r.cfMeshRootDir, strings.TrimPrefix(absPath, "/"))
}

func (r *Runner) cfMeshCheckFileExists(absPath string) bool {
	if r.cfMeshFileExists != nil {
		return r.cfMeshFileExists(absPath)
	}
	_, err := os.Stat(r.cfMeshFSPath(absPath))
	return err == nil
}

func (r *Runner) cfMeshFetchHTTPS(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if r.cfMeshFetchURL != nil {
		return r.cfMeshFetchURL(ctx, rawURL, maxBytes)
	}
	return fetchHTTPSBytes(ctx, rawURL, maxBytes)
}

func (r *Runner) cfMeshCodename() string {
	if strings.TrimSpace(r.cfMeshCodenameOverride) != "" {
		return strings.TrimSpace(r.cfMeshCodenameOverride)
	}
	return detectOSCodename()
}

func (r *Runner) detectMissingCFMeshDeps(distroID string) []string {
	var missing []string
	switch strings.ToLower(strings.TrimSpace(distroID)) {
	case "debian", "ubuntu":
		if !r.cfMeshHasBinary("gpg") {
			missing = append(missing, "gnupg")
		}
		if !r.cfMeshCheckFileExists("/etc/ssl/certs/ca-certificates.crt") {
			missing = append(missing, "ca-certificates")
		}
	case "rhel", "rocky", "almalinux", "centos", "ol", "fedora":
		if !r.cfMeshCheckFileExists("/etc/pki/tls/certs/ca-bundle.crt") && !r.cfMeshCheckFileExists("/etc/ssl/certs/ca-certificates.crt") {
			missing = append(missing, "ca-certificates")
		}
	}
	return missing
}

func (r *Runner) cfMeshIsRoot() bool {
	if r.cfMeshRootOverride != nil {
		return *r.cfMeshRootOverride
	}
	return runtime.GOOS == "linux" && os.Geteuid() == 0
}

func (r *Runner) cfMeshStatePath() string {
	return r.statePath(cfMeshStateFilename)
}

func (r *Runner) loadCFMeshLocalState() (cfMeshLocalState, bool) {
	raw, err := r.stateRead(cfMeshStateFilename)
	if err != nil {
		return cfMeshLocalState{}, false
	}
	var st cfMeshLocalState
	if err := json.Unmarshal(raw, &st); err != nil {
		return cfMeshLocalState{}, false
	}
	if st.MeshCIDR == "" {
		st.MeshCIDR = cfMeshDefaultCIDR
	}
	return st, true
}

func (r *Runner) saveCFMeshLocalState(st cfMeshLocalState) error {
	if err := os.MkdirAll(r.stateDir(), 0o700); err != nil {
		return err
	}
	if st.MeshCIDR == "" {
		st.MeshCIDR = cfMeshDefaultCIDR
	}
	if st.ManagedAt == "" {
		st.ManagedAt = r.clock.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return r.stateWrite(cfMeshStateFilename, raw, 0o600)
}

func (r *Runner) clearCFMeshLocalState() {
	_ = os.Remove(r.cfMeshStatePath())
}

// checkCFMeshDistroSupport enforces the official Cloudflare Mesh Linux support
// matrix so unsupported hosts retain normal proxy capability and report the
// concrete reason instead of failing halfway through package installation.
func checkCFMeshDistroSupport(osName, arch, distroID, distroVersion, serviceManager string) (bool, string) {
	osName = strings.ToLower(strings.TrimSpace(osName))
	arch = strings.ToLower(strings.TrimSpace(arch))
	distroID = strings.ToLower(strings.TrimSpace(distroID))
	distroVersion = strings.TrimSpace(distroVersion)
	serviceManager = strings.ToLower(strings.TrimSpace(serviceManager))

	if osName != "linux" {
		return false, fmt.Sprintf("当前系统 %s 暂不支持自动激活 CF Mesh（仅支持受支持的 Linux 发行版）", osName)
	}
	if arch != "amd64" && arch != "arm64" {
		return false, fmt.Sprintf("当前架构 %s 暂不支持自动安装 Cloudflare Mesh 客户端（仅支持 amd64/arm64）", arch)
	}
	if serviceManager != "systemd" {
		return false, fmt.Sprintf("当前服务管理器 %s 暂不支持自动激活 CF Mesh（需要 systemd）", firstNonEmptyString(serviceManager, "unknown"))
	}
	major := distroMajorVersion(distroVersion)
	switch distroID {
	case "debian":
		if major == "12" || major == "13" {
			return true, ""
		}
		return false, fmt.Sprintf("Debian %s 不在 Cloudflare Mesh 官方支持范围（支持 Debian 12/13）", distroVersion)
	case "ubuntu":
		if distroVersion == "22.04" || distroVersion == "24.04" || distroVersion == "26.04" || strings.HasPrefix(distroVersion, "22.04.") || strings.HasPrefix(distroVersion, "24.04.") || strings.HasPrefix(distroVersion, "26.04.") {
			return true, ""
		}
		return false, fmt.Sprintf("Ubuntu %s 不在 Cloudflare Mesh 官方支持范围（支持 Ubuntu 22.04/24.04/26.04 LTS）", distroVersion)
	case "rhel", "rocky", "almalinux", "centos", "ol":
		if major == "9" || major == "10" {
			return true, ""
		}
		return false, fmt.Sprintf("%s %s 不在 Cloudflare Mesh 官方支持范围（支持 RHEL 系列 9/10）", distroID, distroVersion)
	case "fedora":
		if major == "43" || major == "44" {
			return true, ""
		}
		return false, fmt.Sprintf("Fedora %s 不在 Cloudflare Mesh 官方支持范围（支持 Fedora 43/44）", distroVersion)
	default:
		return false, fmt.Sprintf("发行版 %s %s 不在 Cloudflare Mesh 官方自动安装支持范围", firstNonEmptyString(distroID, "unknown"), distroVersion)
	}
}

func distroMajorVersion(version string) string {
	version = strings.TrimSpace(version)
	if idx := strings.IndexByte(version, '.'); idx > 0 {
		return version[:idx]
	}
	return version
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func cfMeshHealthReportFromSnapshot(snap model.CFMeshManageTaskResult, st cfMeshLocalState) *model.CFMeshHealthReport {
	return &model.CFMeshHealthReport{
		Managed:           true,
		Installed:         snap.Installed,
		Registered:        snap.Registered,
		Connected:         snap.Connected,
		Organization:      firstNonEmptyString(snap.Organization, st.Organization),
		DeviceID:          snap.DeviceID,
		CFNodeID:          st.CFNodeID,
		NetworkID:         st.NetworkID,
		MeshIP:            snap.MeshIP,
		MeshIPv6:          snap.MeshIPv6,
		InterfaceName:     snap.InterfaceName,
		ClientVersion:     snap.ClientVersion,
		ClientChannel:     snap.ClientChannel,
		WarpMemoryBytes:   snap.WarpMemoryBytes,
		WarpRSSBytes:      snap.WarpRSSBytes,
		WarpSwapBytes:     snap.WarpSwapBytes,
		WarpMemoryLimitMB: snap.WarpMemoryLimitMB,
		RouteVerified:     snap.RouteVerified,
		DNSVerified:       snap.DNSVerified,
		ConflictReason:    snap.ConflictReason,
		DistroSupported:   snap.DistroSupported,
		UnsupportedReason: snap.UnsupportedReason,
		CheckedAt:         snap.CheckedAt,
		Error:             snap.Error,
	}
}

func (r *Runner) storeCFMeshHealthReport(report *model.CFMeshHealthReport) {
	r.cfMeshMu.Lock()
	r.cfMeshCached = report
	r.cfMeshCachedAt = time.Now()
	r.cfMeshMu.Unlock()
}

func (r *Runner) refreshCFMeshHealthSnapshot(st cfMeshLocalState) *model.CFMeshHealthReport {
	if !r.cfMeshOpMu.TryLock() {
		return nil
	}
	defer r.cfMeshOpMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	snap := r.inspectCFMeshState(ctx, st.Organization, st.MeshCIDR, &st)
	if ctx.Err() != nil {
		return nil
	}
	report := cfMeshHealthReportFromSnapshot(snap, st)
	r.storeCFMeshHealthReport(report)
	copied := *report
	return &copied
}

func (r *Runner) triggerCFMeshHealthRefreshAsync(st cfMeshLocalState) {
	go func() {
		defer func() {
			r.cfMeshMu.Lock()
			r.cfMeshRefreshing = false
			r.cfMeshMu.Unlock()
		}()
		_ = r.refreshCFMeshHealthSnapshot(st)
	}()
}

func (r *Runner) cachedCFMeshHealth() *model.CFMeshHealthReport {
	st, managed := r.loadCFMeshLocalState()
	if !managed {
		return nil
	}
	r.cfMeshMu.Lock()
	if r.cfMeshCached != nil {
		copied := *r.cfMeshCached
		stale := time.Since(r.cfMeshCachedAt) >= cfMeshHealthCacheTTL
		if stale && !r.cfMeshRefreshing {
			r.cfMeshRefreshing = true
			r.cfMeshMu.Unlock()
			r.triggerCFMeshHealthRefreshAsync(st)
			return &copied
		}
		r.cfMeshMu.Unlock()
		return &copied
	}
	if !r.cfMeshRefreshing {
		r.cfMeshRefreshing = true
		r.cfMeshMu.Unlock()
		r.triggerCFMeshHealthRefreshAsync(st)
		return nil
	}
	r.cfMeshMu.Unlock()
	return nil
}

func (r *Runner) reconcileCFMeshOnStartup(ctx context.Context) {
	st, managed := r.loadCFMeshLocalState()
	if !managed {
		return
	}
	r.cfMeshOpMu.Lock()
	opCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	meshCIDR := strings.TrimSpace(st.MeshCIDR)
	if meshCIDR == "" {
		meshCIDR = cfMeshDefaultCIDR
	}
	_, _ = r.runCFMeshCommand(opCtx, "ip", "-4", "route", "replace", "unreachable", meshCIDR, "metric", cfMeshFailClosedMetric)
	if st.DesiredDisabled {
		if statusOut, err := r.runCFMeshCommand(opCtx, "warp-cli", "--accept-tos", "status"); err == nil && parseWarpConnected(statusOut) {
			_, _ = r.runCFMeshCommand(opCtx, "warp-cli", "--accept-tos", "disconnect")
		}
	}
	cancel()
	r.cfMeshOpMu.Unlock()
	r.invalidateCFMeshHealthCache()
	_ = r.refreshCFMeshHealthSnapshot(st)
}

func (r *Runner) invalidateCFMeshHealthCache() {
	r.cfMeshMu.Lock()
	r.cfMeshCached = nil
	r.cfMeshCachedAt = time.Time{}
	r.cfMeshMu.Unlock()
}

func (r *Runner) runCFMeshManageTask(ctx context.Context, payload model.CFMeshManageTaskPayload) (taskRes model.CFMeshManageTaskResult, taskErr error) {
	r.cfMeshOpMu.Lock()
	defer func() {
		r.cfMeshOpMu.Unlock()
		st, managed := r.loadCFMeshLocalState()
		if !managed {
			r.invalidateCFMeshHealthCache()
			return
		}
		if taskErr == nil && taskRes.CheckedAt != "" && ctx.Err() == nil {
			r.storeCFMeshHealthReport(cfMeshHealthReportFromSnapshot(taskRes, st))
			return
		}
		r.invalidateCFMeshHealthCache()
	}()

	action := strings.ToLower(strings.TrimSpace(payload.Action))
	meshCIDR := strings.TrimSpace(payload.MeshCIDR)
	if meshCIDR == "" {
		meshCIDR = cfMeshDefaultCIDR
	}
	prefix, err := netip.ParsePrefix(meshCIDR)
	if err != nil || !prefix.IsValid() || prefix.Bits() < 8 {
		res := model.CFMeshManageTaskResult{
			OperationID: payload.OperationID,
			Action:      action,
			Stage:       action,
			Error:       "无效的 Mesh 网段配置",
			CheckedAt:   time.Now().UTC().Format(time.RFC3339),
		}
		return res, errors.New(res.Error)
	}
	meshCIDR = prefix.Masked().String()

	localState, hasLocal := r.loadCFMeshLocalState()
	var localPtr *cfMeshLocalState
	if hasLocal {
		localPtr = &localState
	}

	switch action {
	case model.CFMeshActionEnvCheck, model.CFMeshActionStatus, model.CFMeshActionReconcile:
		res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, localPtr)
		res.OperationID = payload.OperationID
		res.Action = action
		res.Stage = action
		if action == model.CFMeshActionEnvCheck {
			if !res.DistroSupported {
				res.OK = false
				res.FailureCode = model.CFMeshFailureUnsupportedSystem
				res.Retryable = false
				res.Error = res.UnsupportedReason
				return res, errors.New(res.Error)
			}
			if !r.cfMeshIsRoot() {
				res.OK = false
				res.FailureCode = model.CFMeshFailurePermissionDenied
				res.Retryable = false
				res.Error = "Agent 缺少 root 权限，无法安装和配置 CF Mesh"
				return res, errors.New(res.Error)
			}
			if res.ConflictReason != "" {
				res.OK = false
				res.FailureCode = model.CFMeshFailureConflict
				res.Retryable = false
				res.Error = res.ConflictReason
				return res, errors.New(res.Error)
			}
		}
		res.OK = res.Error == ""
		if !res.OK {
			return res, errors.New(res.Error)
		}
		return res, nil

	case model.CFMeshActionInstall:
		return r.installCFMeshClient(ctx, payload, meshCIDR, localPtr)
	case model.CFMeshActionUpgradeClient:
		return r.upgradeCFMeshClient(ctx, payload, meshCIDR, localPtr)
	case model.CFMeshActionConfigureMemoryGuard:
		return r.configureCFMeshMemoryGuard(ctx, payload, meshCIDR, localPtr)
	case model.CFMeshActionRegister:
		return r.registerCFMeshNode(ctx, payload, meshCIDR, localPtr)
	case model.CFMeshActionConnect:
		return r.connectCFMeshNode(ctx, payload, meshCIDR, localPtr)
	case model.CFMeshActionDisconnect:
		return r.disconnectCFMeshNode(ctx, payload, meshCIDR, localPtr)
	case model.CFMeshActionRemove:
		return r.removeCFMeshNode(ctx, payload, meshCIDR, localPtr)
	default:
		res := model.CFMeshManageTaskResult{
			OperationID: payload.OperationID,
			Action:      action,
			Stage:       action,
			Error:       fmt.Sprintf("unsupported cf_mesh action %q", action),
			CheckedAt:   time.Now().UTC().Format(time.RFC3339),
		}
		return res, errors.New(res.Error)
	}
}

func (r *Runner) cfMeshHostOSArch() (string, string) {
	osName := runtime.GOOS
	archName := runtime.GOARCH
	if r.cfMeshOSOverride != "" {
		osName = r.cfMeshOSOverride
	}
	if r.cfMeshArchOverride != "" {
		archName = r.cfMeshArchOverride
	}
	return osName, archName
}

func (r *Runner) inspectCFMeshState(ctx context.Context, expectedOrg, meshCIDR string, local *cfMeshLocalState) model.CFMeshManageTaskResult {
	return r.inspectCFMeshStateWithBaseline(ctx, expectedOrg, meshCIDR, local, nil, nil)
}

func (r *Runner) inspectCFMeshStateWithBaseline(
	ctx context.Context,
	expectedOrg, meshCIDR string,
	local *cfMeshLocalState,
	baseline *cfMeshRouteBaseline,
	outRouteCheck *cfMeshRouteCheckResult,
) model.CFMeshManageTaskResult {
	osName, archName := r.cfMeshHostOSArch()
	supported, unsupportedReason := checkCFMeshDistroSupport(
		osName, archName, r.hostInfo.Distro.ID, r.hostInfo.Distro.Version, r.hostInfo.Distro.ServiceManager,
	)
	res := model.CFMeshManageTaskResult{
		DistroSupported:     supported,
		UnsupportedReason:   unsupportedReason,
		MissingDependencies: r.detectMissingCFMeshDeps(r.hostInfo.Distro.ID),
		InstallerReady:      r.checkCFMeshInstallerReady(ctx),
		CheckedAt:           time.Now().UTC().Format(time.RFC3339),
	}

	prefix, _ := netip.ParsePrefix(meshCIDR)
	res.ExistingVPNs = r.detectExistingVPNInterfaces(ctx)

	installed := r.cfMeshHasBinary("warp-cli")
	res.Installed = installed
	res.ClientChannel = r.detectCFMeshClientChannel()
	res.WarpMemoryLimitMB = r.detectWarpMemoryLimitMB()
	if installed {
		if verOut, err := r.runCFMeshCommand(ctx, "warp-cli", "--version"); err == nil {
			res.ClientVersion = parseWarpVersion(verOut)
		}
		res.WarpMemoryBytes, res.WarpRSSBytes, res.WarpSwapBytes = r.detectWarpMemoryStats(ctx)
		if regOut, err := r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "registration", "show"); err == nil {
			reg, org, devID := parseWarpRegistration(regOut)
			res.Registered = reg
			res.Organization = org
			res.DeviceID = devID
			if reg {
				if local == nil {
					res.ConflictReason = "检测到主机已存在外部管理的 Cloudflare WARP 客户端注册，已停止自动激活"
				} else if expectedOrg != "" && org != "" && !strings.EqualFold(org, expectedOrg) {
					res.ConflictReason = fmt.Sprintf("主机已注册到其他 Zero Trust 组织（%s），与目标组织（%s）冲突", org, expectedOrg)
				}
			}
		}
		if statusOut, err := r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "status"); err == nil {
			res.Connected = parseWarpConnected(statusOut)
		}
	}

	// Check route conflicts for meshCIDR on non-CloudflareWARP interfaces and verify routes when connected.
	if routeOut, err := r.runCFMeshCommand(ctx, "ip", "-4", "route", "show"); err == nil {
		res.DefaultRouteIntact = defaultRouteNotHijackedByWarp(routeOut)
		res.FailClosedRouteActive = hasFailClosedMeshRoute(routeOut, meshCIDR)
		if conflict := detectMeshCIDRRouteConflict(routeOut, prefix); conflict != "" && local == nil {
			if res.ConflictReason == "" {
				res.ConflictReason = conflict
			}
		}
		if res.Connected {
			meshIP, ifaceName := r.detectCFMeshInterfaceIP(ctx, prefix)
			res.MeshIP = meshIP
			res.MeshIPv6 = r.detectCFMeshInterfaceIPv6(ctx, ifaceName)
			res.InterfaceName = ifaceName
			routeCheck := r.verifyCFMeshActualRoutes(ctx, prefix, meshIP, ifaceName, routeOut, baseline)
			if outRouteCheck != nil {
				*outRouteCheck = routeCheck
			}
			res.DefaultRouteIntact = routeCheck.defaultRouteIntact
			res.ControllerRouteIntact = routeCheck.controllerRouteIntact
			res.PublicIPv4RouteIntact = routeCheck.publicIPv4RouteIntact
			res.PublicIPv6RouteIntact = routeCheck.publicIPv6RouteIntact
			res.RouteVerified = meshIP != "" && routeCheck.ok
			res.DNSVerified = r.verifyCFMeshDNS(ctx)
		}
	}
	return res
}

func (r *Runner) installCFMeshClient(ctx context.Context, payload model.CFMeshManageTaskPayload, meshCIDR string, local *cfMeshLocalState) (model.CFMeshManageTaskResult, error) {
	res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	res.OperationID = payload.OperationID
	res.Action = model.CFMeshActionInstall
	res.Stage = "install_client"
	if !res.DistroSupported {
		res.FailureCode = model.CFMeshFailureUnsupportedSystem
		res.Retryable = false
		res.Error = res.UnsupportedReason
		return res, errors.New(res.Error)
	}
	if !r.cfMeshIsRoot() {
		res.FailureCode = model.CFMeshFailurePermissionDenied
		res.Retryable = false
		res.Error = "Agent 缺少 root 权限，无法安装 Cloudflare 客户端"
		return res, errors.New(res.Error)
	}
	if res.ConflictReason != "" {
		res.FailureCode = model.CFMeshFailureConflict
		res.Retryable = false
		res.Error = res.ConflictReason
		return res, errors.New(res.Error)
	}
	channel, chErr := normalizeCFMeshChannel(payload.ClientChannel)
	if chErr != nil {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = false
		res.Error = chErr.Error()
		return res, errors.New(res.Error)
	}
	if payload.ApplyMemoryGuard {
		if err := validateCFMeshMemoryLimitMB(payload.WarpMemoryLimitMB); err != nil {
			res.FailureCode = model.CFMeshFailureInstallFailed
			res.Retryable = false
			res.Error = err.Error()
			return res, errors.New(res.Error)
		}
	}
	if res.Installed {
		if err := r.verifyCFMeshClientInstalled(ctx); err != nil {
			res.FailureCode = model.CFMeshFailureInstallFailed
			res.Retryable = true
			res.Error = boundedCFMeshError("已安装的 Cloudflare 客户端校验失败: " + err.Error())
			return res, errors.New(res.Error)
		}
		if payload.ApplyMemoryGuard {
			if _, err := r.applyWarpMemoryGuard(ctx, payload.WarpMemoryLimitMB); err != nil {
				res.FailureCode = model.CFMeshFailureInstallFailed
				res.Retryable = true
				res.Error = boundedCFMeshError(err.Error())
				return res, errors.New(res.Error)
			}
			res.WarpMemoryLimitMB = r.detectWarpMemoryLimitMB()
		}
		res.OK = true
		return res, nil
	}

	// Uninstalled hosts NEVER run APT/RPM directly inside the hardened resident
	// Agent process; they invoke the dedicated root-managed socket-activated
	// oboard-cf-mesh-installer service and never fall back to in-process APT.
	installResp, err := r.callCFMeshInstallerEnsure(ctx, CFMeshInstallerEnsureRequest{
		Channel: channel,
		Upgrade: false,
	})
	if err != nil {
		if errors.Is(err, errCFMeshInstallerUnavailable) {
			res.InstallerReady = false
			res.FailureCode = model.CFMeshFailureInstallerUnavailable
			res.Retryable = false
			res.Error = "本机 CF Mesh 安装组件（oboard-cf-mesh-installer）不可用，请先升级 Agent 以部署安装服务"
			return res, errors.New(res.Error)
		}
		res.FailureCode = firstNonEmptyString(installResp.FailureCode, model.CFMeshFailureInstallFailed)
		res.Retryable = installResp.Retryable
		res.MissingDependencies = installResp.MissingDependencies
		res.Error = boundedCFMeshError(firstNonEmptyString(installResp.Error, err.Error()))
		return res, errors.New(res.Error)
	}
	installedPkg := installResp.PackageName

	if err := r.verifyCFMeshClientInstalled(ctx); err != nil {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = true
		res.PackageName = installedPkg
		res.Error = boundedCFMeshError("软件包安装后校验失败: " + err.Error())
		return res, errors.New(res.Error)
	}
	if payload.ApplyMemoryGuard {
		if _, err := r.applyWarpMemoryGuard(ctx, payload.WarpMemoryLimitMB); err != nil {
			res.FailureCode = model.CFMeshFailureInstallFailed
			res.Retryable = true
			res.PackageName = installedPkg
			res.Error = boundedCFMeshError(err.Error())
			return res, errors.New(res.Error)
		}
	}

	after := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	after.OperationID = payload.OperationID
	after.Action = model.CFMeshActionInstall
	after.Stage = "install_client"
	after.PackageName = installedPkg
	if after.ClientChannel == "" {
		after.ClientChannel = firstNonEmptyString(installResp.ClientChannel, channel)
	}
	after.InstallerReady = true
	if !after.Installed {
		after.FailureCode = model.CFMeshFailureInstallFailed
		after.Retryable = true
		after.Error = "软件包安装完成后未检测到 warp-cli"
		return after, errors.New(after.Error)
	}
	after.OK = true
	return after, nil
}

func (r *Runner) ensureConnectedAndVerified(
	ctx context.Context,
	payload model.CFMeshManageTaskPayload,
	meshCIDR string,
	local *cfMeshLocalState,
	baseline cfMeshRouteBaseline,
	stage string,
) (model.CFMeshManageTaskResult, error) {
	if out, err := r.runCFMeshCommand(ctx, "ip", "-4", "route", "replace", "unreachable", meshCIDR, "metric", cfMeshFailClosedMetric); err != nil {
		res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
		res.OperationID = payload.OperationID
		res.Action = payload.Action
		res.Stage = stage
		res.FailureCode = model.CFMeshFailureRouteVerification
		res.Retryable = true
		res.Error = boundedCFMeshError("配置 Mesh 故障封闭路由失败: " + redact.Text(out))
		return res, errors.New(res.Error)
	}
	if out, err := r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "connect"); err != nil {
		res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
		res.OperationID = payload.OperationID
		res.Action = payload.Action
		res.Stage = stage
		res.FailureCode = model.CFMeshFailureRouteVerification
		res.Retryable = true
		res.Error = boundedCFMeshError("恢复 CF Mesh 连接失败: " + redact.Text(out))
		return res, errors.New(res.Error)
	}

	var verified model.CFMeshManageTaskResult
	var routeCheck cfMeshRouteCheckResult
	deadline := time.Now().Add(20 * time.Second)
	for {
		verified = r.inspectCFMeshStateWithBaseline(ctx, payload.Organization, meshCIDR, local, &baseline, &routeCheck)
		if verified.Connected && verified.MeshIP != "" && verified.RouteVerified && verified.DefaultRouteIntact {
			break
		}
		if r.cfMeshExec != nil || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(1 * time.Second)
	}
	verified.OperationID = payload.OperationID
	verified.Action = payload.Action
	verified.Stage = stage

	rollbackDisconnect := func(reason string) (model.CFMeshManageTaskResult, error) {
		_, _ = r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "disconnect")
		verified.Connected = false
		verified.RouteVerified = false
		verified.FailureCode = model.CFMeshFailureRouteVerification
		verified.Retryable = true
		verified.Error = boundedCFMeshError(reason)
		return verified, errors.New(verified.Error)
	}

	if !verified.Connected {
		return rollbackDisconnect("CF Mesh 客户端未能进入 Connected 状态，已自动断开本次连接")
	}
	if verified.MeshIP == "" {
		return rollbackDisconnect("CF Mesh 已连接，但未检测到网段内的有效 Mesh IP 地址，已自动断开本次连接")
	}
	if !routeCheck.ok {
		reason := routeCheck.errMsg
		if reason == "" {
			reason = "CF Mesh 实际路由核验未通过"
		}
		return rollbackDisconnect(reason + "；已自动断开本次连接以保护管理链路和公网出口，请检查 Split Tunnel（Include）配置")
	}
	if err := r.cfMeshCheckControllerDial(ctx, baseline.controllerDialAddr); err != nil {
		verified.ControllerDialOK = false
		return rollbackDisconnect(fmt.Sprintf("连接 CF Mesh 后无法新建到主控（%s）的管理连接: %v", baseline.controllerDialAddr, err))
	}
	verified.ControllerDialOK = true
	verified.OK = true
	return verified, nil
}

func (r *Runner) upgradeCFMeshClient(ctx context.Context, payload model.CFMeshManageTaskPayload, meshCIDR string, local *cfMeshLocalState) (model.CFMeshManageTaskResult, error) {
	res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	res.OperationID = payload.OperationID
	res.Action = model.CFMeshActionUpgradeClient
	res.Stage = "upgrade_client"
	if !res.DistroSupported {
		res.FailureCode = model.CFMeshFailureUnsupportedSystem
		res.Retryable = false
		res.Error = res.UnsupportedReason
		return res, errors.New(res.Error)
	}
	if !r.cfMeshIsRoot() {
		res.FailureCode = model.CFMeshFailurePermissionDenied
		res.Retryable = false
		res.Error = "Agent 缺少 root 权限，无法升级 Cloudflare 客户端"
		return res, errors.New(res.Error)
	}
	if res.ConflictReason != "" {
		res.FailureCode = model.CFMeshFailureConflict
		res.Retryable = false
		res.Error = res.ConflictReason
		return res, errors.New(res.Error)
	}
	channel, chErr := normalizeCFMeshChannel(payload.ClientChannel)
	if chErr != nil {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = false
		res.Error = chErr.Error()
		return res, errors.New(res.Error)
	}
	if payload.ApplyMemoryGuard {
		if err := validateCFMeshMemoryLimitMB(payload.WarpMemoryLimitMB); err != nil {
			res.FailureCode = model.CFMeshFailureInstallFailed
			res.Retryable = false
			res.Error = err.Error()
			return res, errors.New(res.Error)
		}
	}

	wasConnected := res.Connected
	shouldConnect := wasConnected || (local != nil && !local.DesiredDisabled && res.Registered)
	baseline := r.captureCFMeshRouteBaseline(ctx)

	installResp, err := r.callCFMeshInstallerEnsure(ctx, CFMeshInstallerEnsureRequest{
		Channel: channel,
		Upgrade: true,
	})
	if err != nil {
		if errors.Is(err, errCFMeshInstallerUnavailable) {
			res.InstallerReady = false
			res.FailureCode = model.CFMeshFailureInstallerUnavailable
			res.Retryable = false
			res.Error = boundedCFMeshError(err.Error())
			return res, errors.New(res.Error)
		}
		res.FailureCode = firstNonEmptyString(installResp.FailureCode, model.CFMeshFailureInstallFailed)
		res.Retryable = installResp.Retryable
		res.MissingDependencies = installResp.MissingDependencies
		res.Error = boundedCFMeshError(firstNonEmptyString(installResp.Error, err.Error()))
		return res, errors.New(res.Error)
	}

	if err := r.verifyCFMeshClientInstalled(ctx); err != nil {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = true
		res.PackageName = installResp.PackageName
		res.Error = boundedCFMeshError("升级后校验 Cloudflare 客户端失败: " + err.Error())
		return res, errors.New(res.Error)
	}

	guardChanged := false
	if payload.ApplyMemoryGuard {
		changed, guardErr := r.applyWarpMemoryGuard(ctx, payload.WarpMemoryLimitMB)
		if guardErr != nil {
			res.FailureCode = model.CFMeshFailureInstallFailed
			res.Retryable = true
			res.PackageName = installResp.PackageName
			res.Error = boundedCFMeshError(guardErr.Error())
			return res, errors.New(res.Error)
		}
		guardChanged = changed
	}

	if guardChanged || payload.RestartService {
		if out, restartErr := r.runCFMeshCommand(ctx, "systemctl", "restart", "warp-svc"); restartErr != nil {
			res.FailureCode = model.CFMeshFailureInstallFailed
			res.Retryable = true
			res.PackageName = installResp.PackageName
			res.Error = boundedCFMeshError("重启 warp-svc 失败: " + redact.Text(out))
			return res, errors.New(res.Error)
		}
	} else {
		_, _ = r.runCFMeshCommand(ctx, "systemctl", "enable", "--now", "warp-svc")
	}

	if shouldConnect {
		verified, connErr := r.ensureConnectedAndVerified(ctx, payload, meshCIDR, local, baseline, "upgrade_client")
		verified.PackageName = installResp.PackageName
		if verified.ClientChannel == "" {
			verified.ClientChannel = firstNonEmptyString(installResp.ClientChannel, channel)
		}
		verified.InstallerReady = true
		return verified, connErr
	}

	after := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	after.OperationID = payload.OperationID
	after.Action = model.CFMeshActionUpgradeClient
	after.Stage = "upgrade_client"
	after.PackageName = installResp.PackageName
	if after.ClientChannel == "" {
		after.ClientChannel = firstNonEmptyString(installResp.ClientChannel, channel)
	}
	after.InstallerReady = true
	after.OK = true
	return after, nil
}

func (r *Runner) configureCFMeshMemoryGuard(ctx context.Context, payload model.CFMeshManageTaskPayload, meshCIDR string, local *cfMeshLocalState) (model.CFMeshManageTaskResult, error) {
	res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	res.OperationID = payload.OperationID
	res.Action = model.CFMeshActionConfigureMemoryGuard
	res.Stage = "configure_memory_guard"
	if !r.cfMeshIsRoot() {
		res.FailureCode = model.CFMeshFailurePermissionDenied
		res.Retryable = false
		res.Error = "Agent 缺少 root 权限，无法配置 warp-svc 内存保护"
		return res, errors.New(res.Error)
	}
	if !res.Installed {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = false
		res.Error = "尚未安装 Cloudflare 客户端（未找到 warp-cli）"
		return res, errors.New(res.Error)
	}
	if res.ConflictReason != "" {
		res.FailureCode = model.CFMeshFailureConflict
		res.Retryable = false
		res.Error = res.ConflictReason
		return res, errors.New(res.Error)
	}
	if err := validateCFMeshMemoryLimitMB(payload.WarpMemoryLimitMB); err != nil {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = false
		res.Error = err.Error()
		return res, errors.New(res.Error)
	}

	wasConnected := res.Connected
	shouldConnect := wasConnected || (local != nil && !local.DesiredDisabled && res.Registered)
	baseline := r.captureCFMeshRouteBaseline(ctx)

	changed, err := r.applyWarpMemoryGuard(ctx, payload.WarpMemoryLimitMB)
	if err != nil {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = true
		res.Error = boundedCFMeshError(err.Error())
		return res, errors.New(res.Error)
	}

	if changed || payload.RestartService {
		if out, restartErr := r.runCFMeshCommand(ctx, "systemctl", "restart", "warp-svc"); restartErr != nil {
			res.FailureCode = model.CFMeshFailureInstallFailed
			res.Retryable = true
			res.Error = boundedCFMeshError("重启 warp-svc 使内存上限生效失败: " + redact.Text(out))
			return res, errors.New(res.Error)
		}
		if shouldConnect {
			return r.ensureConnectedAndVerified(ctx, payload, meshCIDR, local, baseline, "configure_memory_guard")
		}
	}

	after := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	after.OperationID = payload.OperationID
	after.Action = model.CFMeshActionConfigureMemoryGuard
	after.Stage = "configure_memory_guard"
	after.OK = true
	return after, nil
}

// ensureCFMeshClientLocally executes the fixed local package installation or
// channel switch/upgrade inside the dedicated root-managed oboard-cf-mesh-installer
// service process.
func (r *Runner) ensureCFMeshClientLocally(ctx context.Context, req CFMeshInstallerEnsureRequest) CFMeshInstallerEnsureResponse {
	resp := CFMeshInstallerEnsureResponse{
		APIVersion: CFMeshInstallerAPIVersion,
	}
	channel, chErr := normalizeCFMeshChannel(req.Channel)
	if chErr != nil {
		resp.FailureCode = model.CFMeshFailureInstallFailed
		resp.Retryable = false
		resp.Error = chErr.Error()
		return resp
	}
	resp.ClientChannel = channel

	osName, archName := r.cfMeshHostOSArch()
	supported, unsupportedReason := checkCFMeshDistroSupport(
		osName, archName, r.hostInfo.Distro.ID, r.hostInfo.Distro.Version, r.hostInfo.Distro.ServiceManager,
	)
	if !supported {
		resp.FailureCode = model.CFMeshFailureUnsupportedSystem
		resp.Retryable = false
		resp.Error = unsupportedReason
		return resp
	}
	if !r.cfMeshIsRoot() {
		resp.FailureCode = model.CFMeshFailurePermissionDenied
		resp.Retryable = false
		resp.Error = "安装服务缺少 root 权限，无法安装 Cloudflare 客户端"
		return resp
	}
	// Preserve any already-installed client without uninstalling or replacing it
	// during ordinary activation (req.Upgrade == false).
	if !req.Upgrade && r.cfMeshHasBinary("warp-cli") {
		if err := r.verifyCFMeshClientInstalled(ctx); err == nil {
			if verOut, verErr := r.runCFMeshCommand(ctx, "warp-cli", "--version"); verErr == nil {
				resp.ClientVersion = parseWarpVersion(verOut)
			}
			if detected := r.detectCFMeshClientChannel(); detected != "" {
				resp.ClientChannel = detected
			}
			resp.OK = true
			return resp
		}
	}

	var (
		installedPkg string
		installErr   error
	)
	distro := strings.ToLower(strings.TrimSpace(r.hostInfo.Distro.ID))
	switch distro {
	case "debian", "ubuntu":
		codename := r.cfMeshCodename()
		if codename == "" {
			resp.FailureCode = model.CFMeshFailureUnsupportedSystem
			resp.Retryable = false
			resp.Error = "无法识别 Debian/Ubuntu 发行版代号（VERSION_CODENAME）"
			return resp
		}
		installedPkg, installErr = r.installCloudflareAptPackage(ctx, codename, channel, req.Upgrade)
	case "rhel", "rocky", "almalinux", "centos", "ol", "fedora":
		installedPkg, installErr = r.installCloudflareRPMPackage(ctx, channel, req.Upgrade)
	default:
		resp.FailureCode = model.CFMeshFailureUnsupportedSystem
		resp.Retryable = false
		resp.Error = unsupportedReason
		return resp
	}
	if installErr != nil {
		var typedErr *cfMeshTypedError
		var depErr *cfMeshDependencyError
		switch {
		case errors.As(installErr, &typedErr):
			resp.FailureCode = typedErr.Code
			resp.Retryable = typedErr.Retryable
			resp.MissingDependencies = typedErr.MissingDependencies
			resp.Error = boundedCFMeshError(typedErr.Error())
		case errors.As(installErr, &depErr):
			resp.FailureCode = model.CFMeshFailureMissingDependency
			resp.Retryable = true
			resp.MissingDependencies = depErr.Missing
			resp.Error = boundedCFMeshError(depErr.Error())
		default:
			resp.FailureCode = model.CFMeshFailureInstallFailed
			resp.Retryable = true
			resp.Error = boundedCFMeshError("安装 Cloudflare 软件包失败: " + installErr.Error())
		}
		return resp
	}
	if err := r.verifyCFMeshClientInstalled(ctx); err != nil {
		resp.FailureCode = model.CFMeshFailureInstallFailed
		resp.Retryable = true
		resp.PackageName = installedPkg
		resp.Error = boundedCFMeshError("软件包安装后校验失败: " + err.Error())
		return resp
	}
	if verOut, verErr := r.runCFMeshCommand(ctx, "warp-cli", "--version"); verErr == nil {
		resp.ClientVersion = parseWarpVersion(verOut)
	}
	if detected := r.detectCFMeshClientChannel(); detected != "" {
		resp.ClientChannel = detected
	}
	resp.PackageName = installedPkg
	resp.OK = true
	return resp
}

func (r *Runner) verifyCFMeshClientInstalled(ctx context.Context) error {
	if !r.cfMeshHasBinary("warp-cli") {
		return errors.New("未找到 warp-cli 可执行文件")
	}
	if out, err := r.runCFMeshCommand(ctx, "warp-cli", "--version"); err != nil {
		return fmt.Errorf("warp-cli --version 失败: %v (%s)", err, boundedCFMeshError(out))
	}
	if out, err := r.runCFMeshCommand(ctx, "systemctl", "cat", "warp-svc"); err != nil {
		return fmt.Errorf("未检测到 warp-svc systemd 服务: %v (%s)", err, boundedCFMeshError(out))
	}
	return nil
}

func classifyAptCommandError(out string, err error) (string, bool) {
	combined := strings.ToLower(out)
	if err != nil {
		combined += " " + strings.ToLower(err.Error())
	}
	busyHints := []string{
		"could not get lock",
		"unable to acquire the dpkg frontend lock",
		"unable to lock directory",
		"is held by process",
		"/var/lib/dpkg/lock",
		"/var/lib/apt/lists/lock",
		"resource temporarily unavailable",
	}
	for _, hint := range busyHints {
		if strings.Contains(combined, hint) {
			return model.CFMeshFailureAptBusy, true
		}
	}
	sigHints := []string{
		"no_pubkey",
		"expkeysig",
		"badsig",
		"gpg error",
		"is not signed",
		"signatures couldn't be verified",
		"the following signatures were invalid",
		"cloudflare-warp-archive-keyring.gpg",
		"signed-by",
	}
	for _, hint := range sigHints {
		if strings.Contains(combined, hint) {
			return model.CFMeshFailureAptSignatureFailed, false
		}
	}
	return model.CFMeshFailureInstallFailed, true
}

func (r *Runner) verifyCFMeshKeyringReadableByApt(ctx context.Context, path string) error {
	if r.cfMeshVerifyAptReadable != nil {
		return r.cfMeshVerifyAptReadable(ctx, path)
	}
	return cfMeshVerifyKeyringReadableByAptOS(ctx, path)
}

func (r *Runner) installCloudflareAptPackage(ctx context.Context, codename, channel string, upgrade bool) (string, error) {
	if !validCodename(codename) {
		return "", errors.New("invalid distro codename")
	}
	channel, err := normalizeCFMeshChannel(channel)
	if err != nil {
		return "", err
	}
	component := "main"
	if channel == model.CFMeshChannelBeta {
		component = "beta"
	}

	// Ensure prerequisites (gnupg, ca-certificates) are installed from the
	// system's existing repositories BEFORE adding Cloudflare's APT source.
	// Never bypass APT signature verification.
	missingDeps := r.detectMissingCFMeshDeps("debian")
	if len(missingDeps) > 0 {
		if !r.cfMeshHasBinary("apt-get") {
			return "", &cfMeshDependencyError{
				Missing: append(missingDeps, "apt-get"),
				Err:     errors.New("系统缺少 apt-get，无法自动补齐依赖"),
			}
		}
		if out, err := r.runCFMeshCommand(ctx, "apt-get", "update", "-qq"); err != nil {
			code, retryable := classifyAptCommandError(out, err)
			if code == model.CFMeshFailureAptBusy || code == model.CFMeshFailureAptSignatureFailed {
				return "", &cfMeshTypedError{
					Code:      code,
					Retryable: retryable,
					Err:       fmt.Errorf("补齐依赖时 apt-get update 失败: %v (%s)", err, boundedCFMeshError(out)),
				}
			}
			return "", &cfMeshDependencyError{
				Missing: missingDeps,
				Err:     fmt.Errorf("从系统仓库更新索引以补齐依赖失败: %v (%s)", err, boundedCFMeshError(out)),
			}
		}
		installArgs := append([]string{"install", "-y", "-qq"}, missingDeps...)
		if out, err := r.runCFMeshCommand(ctx, "apt-get", installArgs...); err != nil {
			code, retryable := classifyAptCommandError(out, err)
			if code == model.CFMeshFailureAptBusy || code == model.CFMeshFailureAptSignatureFailed {
				return "", &cfMeshTypedError{
					Code:      code,
					Retryable: retryable,
					Err:       fmt.Errorf("补齐依赖时 apt-get install 失败: %v (%s)", err, boundedCFMeshError(out)),
				}
			}
			return "", &cfMeshDependencyError{
				Missing: missingDeps,
				Err:     fmt.Errorf("从系统仓库安装依赖失败: %v (%s)", err, boundedCFMeshError(out)),
			}
		}
		if stillMissing := r.detectMissingCFMeshDeps("debian"); len(stillMissing) > 0 {
			return "", &cfMeshDependencyError{
				Missing: stillMissing,
				Err:     errors.New("安装后仍未检测到所需系统依赖"),
			}
		}
	}

	keyData, err := r.cfMeshFetchHTTPS(ctx, cfMeshGPGKeyURL, 1<<20)
	if err != nil {
		return "", fmt.Errorf("下载 Cloudflare APT 签名公钥失败: %w", err)
	}
	keyringPath := r.cfMeshFSPath(cfMeshAPTKeyringPath)
	keyringDir := filepath.Dir(keyringPath)
	if err := os.MkdirAll(keyringDir, 0o755); err != nil {
		return "", err
	}

	// Stage GPG dearmor inside an isolated temp directory on the same filesystem
	// as the final keyring, set root:root 0644 explicitly, atomically rename into
	// place (repairing any preexisting 0600 keyring), and verify _apt readability
	// before invoking apt-get update. Never publish a broken keyring.
	stageDir, err := os.MkdirTemp(keyringDir, ".cf-mesh-gpg-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stageDir)

	stagedASC := filepath.Join(stageDir, "pubkey.asc")
	stagedKeyring := filepath.Join(stageDir, "cloudflare-warp-archive-keyring.gpg")
	if err := os.WriteFile(stagedASC, keyData, 0o600); err != nil {
		return "", err
	}
	if out, err := r.runCFMeshCommand(ctx, "gpg", "--yes", "--dearmor", "-o", stagedKeyring, stagedASC); err != nil {
		return "", &cfMeshTypedError{
			Code:      model.CFMeshFailureAptSignatureFailed,
			Retryable: false,
			Err:       fmt.Errorf("转换 Cloudflare APT 公钥失败（gpg dearmor）: %v (%s)", err, boundedCFMeshError(out)),
		}
	}
	stagedInfo, statErr := os.Stat(stagedKeyring)
	if statErr != nil || !stagedInfo.Mode().IsRegular() || stagedInfo.Size() == 0 {
		return "", &cfMeshTypedError{
			Code:      model.CFMeshFailureAptSignatureFailed,
			Retryable: false,
			Err:       errors.New("gpg --dearmor 未生成有效的非空公钥文件"),
		}
	}
	if err := cfMeshChownRoot(stagedKeyring); err != nil {
		return "", &cfMeshTypedError{
			Code:      model.CFMeshFailureAptSignatureFailed,
			Retryable: false,
			Err:       fmt.Errorf("设置公钥属主 root:root 失败: %w", err),
		}
	}
	if err := os.Chmod(stagedKeyring, 0o644); err != nil {
		return "", &cfMeshTypedError{
			Code:      model.CFMeshFailureAptSignatureFailed,
			Retryable: false,
			Err:       fmt.Errorf("设置公钥权限 0644 失败: %w", err),
		}
	}
	if err := os.Rename(stagedKeyring, keyringPath); err != nil {
		return "", &cfMeshTypedError{
			Code:      model.CFMeshFailureAptSignatureFailed,
			Retryable: false,
			Err:       fmt.Errorf("原子替换正式公钥文件失败: %w", err),
		}
	}
	if err := r.verifyCFMeshKeyringReadableByApt(ctx, keyringPath); err != nil {
		return "", &cfMeshTypedError{
			Code:      model.CFMeshFailureAptSignatureFailed,
			Retryable: false,
			Err:       fmt.Errorf("校验 _apt 读取公钥权限失败: %w", err),
		}
	}

	sourcesPath := r.cfMeshFSPath(cfMeshAPTSourcesPath)
	sourcesDir := filepath.Dir(sourcesPath)
	if err := os.MkdirAll(sourcesDir, 0o755); err != nil {
		return "", err
	}
	prevSources, prevSourcesErr := os.ReadFile(sourcesPath)
	sourcesExisted := prevSourcesErr == nil
	restoreSources := func() {
		if sourcesExisted {
			_ = writeRootUnitFileAtomic(sourcesPath, string(prevSources))
		} else {
			_ = os.Remove(sourcesPath)
		}
	}
	repoLine := fmt.Sprintf("deb [signed-by=%s] https://pkg.cloudflareclient.com/ %s %s\n", cfMeshAPTKeyringPath, codename, component)
	if err := writeRootUnitFileAtomic(sourcesPath, repoLine); err != nil {
		return "", err
	}
	if out, err := r.runCFMeshCommand(ctx, "apt-get", "update", "-qq"); err != nil {
		restoreSources()
		code, retryable := classifyAptCommandError(out, err)
		return "", &cfMeshTypedError{
			Code:      code,
			Retryable: retryable,
			Err:       fmt.Errorf("apt-get update: %v (%s)", err, boundedCFMeshError(out)),
		}
	}
	pkgName := ""
	if upgrade {
		pkgName = r.detectInstalledCloudflareAptPackage(ctx)
	}
	if pkgName == "" {
		pkgName = r.selectCloudflareAptPackage(ctx)
	}
	installArgs := []string{"install", "-y", "-qq", pkgName}
	if upgrade {
		if candidate := r.selectCloudflareAptCandidateVersion(ctx, pkgName); candidate != "" {
			installArgs = []string{"install", "-y", "-qq", "--allow-downgrades", pkgName + "=" + candidate}
		}
	}
	if out, err := r.runCFMeshCommand(ctx, "apt-get", installArgs...); err != nil {
		if upgrade {
			restoreSources()
		}
		code, retryable := classifyAptCommandError(out, err)
		return "", &cfMeshTypedError{
			Code:      code,
			Retryable: retryable,
			Err:       fmt.Errorf("apt-get install %s: %v (%s)", pkgName, err, boundedCFMeshError(out)),
		}
	}
	return pkgName, nil
}

func (r *Runner) detectInstalledCloudflareAptPackage(ctx context.Context) string {
	for _, candidate := range []string{"cloudflare-mesh", "cloudflare-warp"} {
		out, err := r.runCFMeshCommand(ctx, "dpkg-query", "-W", "-f=${Status}\n", candidate)
		if err == nil && strings.Contains(strings.ToLower(out), "install ok installed") {
			return candidate
		}
	}
	return ""
}

func (r *Runner) selectCloudflareAptCandidateVersion(ctx context.Context, pkgName string) string {
	out, err := r.runCFMeshCommand(ctx, "apt-cache", "policy", pkgName)
	if err != nil {
		return ""
	}
	// Prefer an explicit version advertised by pkg.cloudflareclient.com in the
	// version table (so switching beta -> stable picks the main repo version even
	// when a newer beta version is currently installed).
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if strings.Contains(line, "pkg.cloudflareclient.com") && i > 0 {
			for j := i - 1; j >= 0; j-- {
				prev := strings.TrimSpace(lines[j])
				if prev == "" || strings.HasPrefix(prev, "500 ") || strings.HasPrefix(prev, "100 ") {
					continue
				}
				fields := strings.Fields(prev)
				ver := ""
				if len(fields) >= 2 && fields[0] == "***" {
					ver = fields[1]
				} else if len(fields) >= 1 {
					ver = fields[0]
				}
				if validPackageVersion(ver) {
					return ver
				}
				break
			}
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Candidate:") {
			ver := strings.TrimSpace(strings.TrimPrefix(trimmed, "Candidate:"))
			if validPackageVersion(ver) {
				return ver
			}
		}
	}
	return ""
}

func (r *Runner) selectCloudflareAptPackage(ctx context.Context) string {
	out, err := r.runCFMeshCommand(ctx, "apt-cache", "show", "cloudflare-mesh")
	trimmed := strings.TrimSpace(out)
	if err == nil && trimmed != "" && !strings.Contains(strings.ToLower(trimmed), "no packages found") {
		return "cloudflare-mesh"
	}
	return "cloudflare-warp"
}

func (r *Runner) detectInstalledCloudflareRPMPackage(ctx context.Context) string {
	for _, candidate := range []string{"cloudflare-mesh", "cloudflare-warp"} {
		if _, err := r.runCFMeshCommand(ctx, "rpm", "-q", candidate); err == nil {
			return candidate
		}
	}
	return ""
}

func (r *Runner) selectCloudflareRPMPackage(ctx context.Context, pkgMgr string) string {
	out, err := r.runCFMeshCommand(ctx, pkgMgr, "info", "cloudflare-mesh")
	if err == nil && strings.TrimSpace(out) != "" {
		return "cloudflare-mesh"
	}
	return "cloudflare-warp"
}

func (r *Runner) installCloudflareRPMPackage(ctx context.Context, channel string, upgrade bool) (string, error) {
	channel, err := normalizeCFMeshChannel(channel)
	if err != nil {
		return "", err
	}
	pkgMgr := "dnf"
	if !r.cfMeshHasBinary("dnf") {
		if r.cfMeshHasBinary("yum") {
			pkgMgr = "yum"
		} else {
			return "", &cfMeshDependencyError{
				Missing: []string{"dnf/yum"},
				Err:     errors.New("系统缺少 dnf/yum，无法安装软件包"),
			}
		}
	}
	missingDeps := r.detectMissingCFMeshDeps("rhel")
	if len(missingDeps) > 0 {
		installArgs := append([]string{"install", "-y"}, missingDeps...)
		if out, err := r.runCFMeshCommand(ctx, pkgMgr, installArgs...); err != nil {
			return "", &cfMeshDependencyError{
				Missing: missingDeps,
				Err:     fmt.Errorf("从系统仓库安装依赖失败: %v (%s)", err, boundedCFMeshError(out)),
			}
		}
		if stillMissing := r.detectMissingCFMeshDeps("rhel"); len(stillMissing) > 0 {
			return "", &cfMeshDependencyError{
				Missing: stillMissing,
				Err:     errors.New("安装后仍未检测到所需系统依赖"),
			}
		}
	}
	repoURL := cfMeshRPMRepoURL
	if channel == model.CFMeshChannelBeta {
		repoURL = cfMeshRPMBetaRepoURL
	}
	repoData, err := r.cfMeshFetchHTTPS(ctx, repoURL, 1<<20)
	if err != nil {
		return "", fmt.Errorf("下载 Cloudflare RPM 源配置失败: %w", err)
	}
	repoPath := r.cfMeshFSPath(cfMeshRPMRepoPath)
	if err := os.MkdirAll(filepath.Dir(repoPath), 0o755); err != nil {
		return "", err
	}
	prevRepo, prevRepoErr := os.ReadFile(repoPath)
	repoExisted := prevRepoErr == nil
	restoreRepo := func() {
		if repoExisted {
			_ = writeRootUnitFileAtomic(repoPath, string(prevRepo))
		} else {
			_ = os.Remove(repoPath)
		}
	}
	if err := writeRootUnitFileAtomic(repoPath, string(repoData)); err != nil {
		return "", err
	}
	pkgName := ""
	if upgrade {
		pkgName = r.detectInstalledCloudflareRPMPackage(ctx)
	}
	if pkgName == "" {
		pkgName = r.selectCloudflareRPMPackage(ctx, pkgMgr)
	}
	if upgrade {
		_, _ = r.runCFMeshCommand(ctx, pkgMgr, "clean", "expire-cache")
		if out, err := r.runCFMeshCommand(ctx, pkgMgr, "distro-sync", "-y", "--refresh", pkgName); err != nil {
			restoreRepo()
			return "", fmt.Errorf("%s distro-sync %s: %v (%s)", pkgMgr, pkgName, err, boundedCFMeshError(out))
		}
		return pkgName, nil
	}
	if out, err := r.runCFMeshCommand(ctx, pkgMgr, "install", "-y", pkgName); err != nil {
		return "", fmt.Errorf("%s install %s: %v (%s)", pkgMgr, pkgName, err, boundedCFMeshError(out))
	}
	return pkgName, nil
}

func (r *Runner) registerCFMeshNode(ctx context.Context, payload model.CFMeshManageTaskPayload, meshCIDR string, local *cfMeshLocalState) (model.CFMeshManageTaskResult, error) {
	res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	res.OperationID = payload.OperationID
	res.Action = model.CFMeshActionRegister
	res.Stage = "register_node"
	if !r.cfMeshIsRoot() {
		res.FailureCode = model.CFMeshFailurePermissionDenied
		res.Retryable = false
		res.Error = "Agent 缺少 root 权限，无法注册 CF Mesh 节点"
		return res, errors.New(res.Error)
	}
	if !res.Installed {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = true
		res.Error = "尚未安装 Cloudflare 客户端"
		return res, errors.New(res.Error)
	}
	if res.ConflictReason != "" {
		res.FailureCode = model.CFMeshFailureConflict
		res.Retryable = false
		res.Error = res.ConflictReason
		return res, errors.New(res.Error)
	}
	if !payload.AcceptTOS {
		res.FailureCode = model.CFMeshFailureRegisterFailed
		res.Retryable = false
		res.Error = "尚未确认 Cloudflare 官方客户端条款"
		return res, errors.New(res.Error)
	}
	token := strings.TrimSpace(payload.ConnectorToken)
	if token == "" {
		res.FailureCode = model.CFMeshFailureRegisterFailed
		res.Retryable = false
		res.Error = "缺少节点注册凭据"
		return res, errors.New(res.Error)
	}

	// Ensure warp-svc is running before registration.
	_, _ = r.runCFMeshCommand(ctx, "systemctl", "enable", "--now", "warp-svc")

	// If already registered under OBoard management for the exact same node & org, keep idempotent.
	if res.Registered && local != nil && local.CFNodeID == payload.CFNodeID && (payload.Organization == "" || strings.EqualFold(res.Organization, payload.Organization)) {
		res.OK = true
		return res, nil
	}

	// Register non-interactively using the node-scoped connector token.
	out, err := r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "connector", "new", token)
	if err != nil {
		// Never include the token in any error string.
		safeOut := strings.ReplaceAll(redact.Text(out), token, "[redacted]")
		res.FailureCode = model.CFMeshFailureRegisterFailed
		res.Retryable = true
		res.Error = boundedCFMeshError("注册 CF Mesh 节点失败: " + safeOut)
		return res, errors.New(res.Error)
	}

	if err := r.saveCFMeshLocalState(cfMeshLocalState{
		NetworkID:        payload.NetworkID,
		Organization:     strings.TrimSpace(payload.Organization),
		CFNodeID:         strings.TrimSpace(payload.CFNodeID),
		MeshCIDR:         meshCIDR,
		ConfigGeneration: payload.ConfigGeneration,
		DesiredDisabled:  false,
		ManagedAt:        time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		res.FailureCode = model.CFMeshFailureRegisterFailed
		res.Retryable = true
		res.Error = "保存本机 CF Mesh 元数据失败: " + err.Error()
		return res, errors.New(res.Error)
	}

	st, _ := r.loadCFMeshLocalState()
	after := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, &st)
	after.OperationID = payload.OperationID
	after.Action = model.CFMeshActionRegister
	after.Stage = "register_node"
	if !after.Registered {
		after.FailureCode = model.CFMeshFailureRegisterFailed
		after.Retryable = true
		after.Error = "节点注册后未能确认本机身份"
		return after, errors.New(after.Error)
	}
	after.OK = true
	return after, nil
}

func (r *Runner) connectCFMeshNode(ctx context.Context, payload model.CFMeshManageTaskPayload, meshCIDR string, local *cfMeshLocalState) (model.CFMeshManageTaskResult, error) {
	res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	res.OperationID = payload.OperationID
	res.Action = model.CFMeshActionConnect
	res.Stage = "connect"
	if !r.cfMeshIsRoot() {
		res.FailureCode = model.CFMeshFailurePermissionDenied
		res.Retryable = false
		res.Error = "Agent 缺少 root 权限，无法启动 CF Mesh 连接"
		return res, errors.New(res.Error)
	}
	if !res.Installed {
		res.FailureCode = model.CFMeshFailureInstallFailed
		res.Retryable = true
		res.Error = "CF Mesh 客户端尚未安装"
		return res, errors.New(res.Error)
	}
	if !res.Registered {
		res.FailureCode = model.CFMeshFailureRegisterFailed
		res.Retryable = true
		res.Error = "CF Mesh 节点尚未完成注册"
		return res, errors.New(res.Error)
	}
	if res.ConflictReason != "" {
		res.FailureCode = model.CFMeshFailureConflict
		res.Retryable = false
		res.Error = res.ConflictReason
		return res, errors.New(res.Error)
	}

	// Capture pre-connect route baseline (enabled IPv4/IPv6 families and resolved
	// Controller IPs) so post-connect checks verify policy routing against reality.
	baseline := r.captureCFMeshRouteBaseline(ctx)

	if payload.ApplyMemoryGuard {
		changed, err := r.applyWarpMemoryGuard(ctx, payload.WarpMemoryLimitMB)
		if err != nil {
			res.FailureCode = model.CFMeshFailureInstallFailed
			res.Retryable = true
			res.Error = boundedCFMeshError(err.Error())
			return res, errors.New(res.Error)
		}
		if changed {
			_, _ = r.runCFMeshCommand(ctx, "systemctl", "restart", "warp-svc")
		}
	}

	_, _ = r.runCFMeshCommand(ctx, "systemctl", "enable", "--now", "warp-svc")

	// Install fail-closed fallback route so if CloudflareWARP drops, traffic to
	// meshCIDR fails closed instead of falling into the public default route.
	if out, err := r.runCFMeshCommand(ctx, "ip", "-4", "route", "replace", "unreachable", meshCIDR, "metric", cfMeshFailClosedMetric); err != nil {
		res.FailureCode = model.CFMeshFailureRouteVerification
		res.Retryable = true
		res.Error = boundedCFMeshError("配置 Mesh 故障封闭路由失败: " + redact.Text(out))
		return res, errors.New(res.Error)
	}

	if out, err := r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "connect"); err != nil {
		res.FailureCode = model.CFMeshFailureRouteVerification
		res.Retryable = true
		res.Error = boundedCFMeshError("启动 CF Mesh 连接失败: " + redact.Text(out))
		return res, errors.New(res.Error)
	}

	if local != nil {
		local.DesiredDisabled = false
		if payload.ConfigGeneration > local.ConfigGeneration {
			local.ConfigGeneration = payload.ConfigGeneration
		}
		_ = r.saveCFMeshLocalState(*local)
	}

	// Poll briefly for interface + actual policy-route convergence.
	var verified model.CFMeshManageTaskResult
	var routeCheck cfMeshRouteCheckResult
	deadline := time.Now().Add(15 * time.Second)
	for {
		verified = r.inspectCFMeshStateWithBaseline(ctx, payload.Organization, meshCIDR, local, &baseline, &routeCheck)
		if verified.Connected && verified.MeshIP != "" && verified.RouteVerified && verified.DefaultRouteIntact {
			break
		}
		if r.cfMeshExec != nil || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(1 * time.Second)
	}
	verified.OperationID = payload.OperationID
	verified.Action = model.CFMeshActionConnect
	verified.Stage = "verify_state"

	rollbackDisconnect := func(reason string) (model.CFMeshManageTaskResult, error) {
		_, _ = r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "disconnect")
		verified.Connected = false
		verified.RouteVerified = false
		verified.FailureCode = model.CFMeshFailureRouteVerification
		verified.Retryable = true
		verified.Error = boundedCFMeshError(reason)
		return verified, errors.New(verified.Error)
	}

	if !verified.Connected {
		return rollbackDisconnect("CF Mesh 客户端未能进入 Connected 状态，已自动断开本次连接")
	}
	if verified.MeshIP == "" {
		return rollbackDisconnect("CF Mesh 已连接，但未检测到网段内的有效 Mesh IP 地址，已自动断开本次连接")
	}
	if !routeCheck.ok {
		reason := routeCheck.errMsg
		if reason == "" {
			reason = "CF Mesh 实际路由核验未通过"
		}
		return rollbackDisconnect(reason + "；已自动断开本次连接以保护管理链路和公网出口，请检查 Split Tunnel（Include）配置")
	}

	// Verify a fresh TCP connection can still be established to Controller.
	if err := r.cfMeshCheckControllerDial(ctx, baseline.controllerDialAddr); err != nil {
		verified.ControllerDialOK = false
		return rollbackDisconnect(fmt.Sprintf("连接 CF Mesh 后无法新建到主控（%s）的管理连接: %v", baseline.controllerDialAddr, err))
	}
	verified.ControllerDialOK = true
	verified.OK = true
	return verified, nil
}

func (r *Runner) disconnectCFMeshNode(ctx context.Context, payload model.CFMeshManageTaskPayload, meshCIDR string, local *cfMeshLocalState) (model.CFMeshManageTaskResult, error) {
	if !r.cfMeshIsRoot() {
		res := model.CFMeshManageTaskResult{
			OperationID: payload.OperationID,
			Action:      model.CFMeshActionDisconnect,
			Stage:       "disconnect",
			Error:       "Agent 缺少 root 权限，无法停用 CF Mesh",
			CheckedAt:   time.Now().UTC().Format(time.RFC3339),
		}
		return res, errors.New(res.Error)
	}
	if r.cfMeshHasBinary("warp-cli") {
		if out, err := r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "disconnect"); err != nil {
			res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
			res.OperationID = payload.OperationID
			res.Action = model.CFMeshActionDisconnect
			res.Stage = "disconnect"
			res.Error = boundedCFMeshError("断开 CF Mesh 客户端失败: " + redact.Text(out))
			return res, errors.New(res.Error)
		}
	}
	if local != nil {
		local.DesiredDisabled = true
		_ = r.saveCFMeshLocalState(*local)
	}
	after := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
	after.OperationID = payload.OperationID
	after.Action = model.CFMeshActionDisconnect
	after.Stage = "disconnect"
	after.OK = true
	return after, nil
}

func (r *Runner) removeCFMeshNode(ctx context.Context, payload model.CFMeshManageTaskPayload, meshCIDR string, local *cfMeshLocalState) (model.CFMeshManageTaskResult, error) {
	if !r.cfMeshIsRoot() {
		res := model.CFMeshManageTaskResult{
			OperationID: payload.OperationID,
			Action:      model.CFMeshActionRemove,
			Stage:       "remove",
			Error:       "Agent 缺少 root 权限，无法移除本机 CF Mesh 注册",
			CheckedAt:   time.Now().UTC().Format(time.RFC3339),
		}
		return res, errors.New(res.Error)
	}
	if r.cfMeshHasBinary("warp-cli") {
		_, _ = r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "disconnect")
		if out, err := r.runCFMeshCommand(ctx, "warp-cli", "--accept-tos", "registration", "delete"); err != nil {
			// Ignore "no registration" errors so removal stays idempotent.
			lower := strings.ToLower(out)
			if !strings.Contains(lower, "missing") && !strings.Contains(lower, "not registered") && !strings.Contains(lower, "no registration") {
				res := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, local)
				res.OperationID = payload.OperationID
				res.Action = model.CFMeshActionRemove
				res.Stage = "remove"
				res.Error = boundedCFMeshError("移除本机 CF Mesh 注册失败: " + redact.Text(out))
				return res, errors.New(res.Error)
			}
		}
	}
	_, _ = r.runCFMeshCommand(ctx, "ip", "-4", "route", "del", "unreachable", meshCIDR, "metric", cfMeshFailClosedMetric)
	_, _ = r.applyWarpMemoryGuard(ctx, 0)
	r.clearCFMeshLocalState()

	after := r.inspectCFMeshState(ctx, payload.Organization, meshCIDR, nil)
	after.OperationID = payload.OperationID
	after.Action = model.CFMeshActionRemove
	after.Stage = "remove"
	after.OK = true
	return after, nil
}

func (r *Runner) runProbeMeshLinkTask(ctx context.Context, payload model.ProbeMeshLinkTaskPayload) (model.ProbeMeshLinkTaskResult, error) {
	result := model.ProbeMeshLinkTaskResult{
		OperationID:  payload.OperationID,
		TargetMeshIP: strings.TrimSpace(payload.TargetMeshIP),
		TargetPort:   payload.TargetPort,
		Protocol:     strings.TrimSpace(payload.Protocol),
		CheckedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	meshCIDR := strings.TrimSpace(payload.MeshCIDR)
	if meshCIDR == "" {
		meshCIDR = cfMeshDefaultCIDR
	}
	prefix, err := netip.ParsePrefix(meshCIDR)
	if err != nil || !prefix.IsValid() {
		result.Error = "无效的 Mesh 网段"
		return result, errors.New(result.Error)
	}
	targetAddr, err := netip.ParseAddr(result.TargetMeshIP)
	if err != nil || !prefix.Contains(targetAddr.Unmap()) {
		result.Error = "目标 Mesh 地址不在当前互联网络网段内"
		return result, errors.New(result.Error)
	}
	if strings.EqualFold(strings.TrimSpace(payload.Mode), "latency") {
		return r.runCFMeshLatencyProbe(ctx, payload, targetAddr.Unmap(), result)
	}
	if payload.TargetPort < 1 || payload.TargetPort > 65535 {
		result.Error = "无效的目标链式端口"
		return result, errors.New(result.Error)
	}

	// Step 1: Verify raw TCP reachability over CF Mesh to target Mesh IP:port.
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, tcpErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(targetAddr.Unmap().String(), strconv.Itoa(payload.TargetPort)))
	if tcpErr == nil {
		result.TCPReachable = true
		_ = conn.Close()
	}

	// Step 2: Run real chain protocol verification through the isolated kernel mesh-probe endpoint.
	if len(payload.Outbound) == 0 {
		if !result.TCPReachable {
			result.Error = "无法经 CF Mesh 连接到目标链式端口"
			return result, errors.New(result.Error)
		}
		result.OK = true
		return result, nil
	}

	reqBody, err := json.Marshal(map[string]any{
		"mesh_cidr": prefix.Masked().String(),
		"outbound":  payload.Outbound,
	})
	if err != nil {
		result.Error = "编码链式探测配置失败"
		return result, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, "http://oboard-sb/outbounds/mesh-probe", bytes.NewReader(reqBody))
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := r.coreClient
	if client == nil {
		client = unixHTTPClient(r.coreAPISocketPath())
	}
	resp, err := client.Do(req)
	if err != nil {
		result.Error = "调用内核执行 CF Mesh 协议探测失败"
		return result, errors.New(result.Error)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msg := strings.TrimSpace(redact.Text(string(bodyBytes)))
		if msg == "" {
			msg = fmt.Sprintf("内核协议探测返回 HTTP %d", resp.StatusCode)
		}
		result.Error = boundedCFMeshError("CF Mesh 真实链式协议验证失败: " + msg)
		return result, errors.New(result.Error)
	}
	var probeResp struct {
		OK        bool   `json:"ok"`
		LatencyMS int64  `json:"latency_ms"`
		ExitIP    string `json:"exit_ip"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2048)).Decode(&probeResp); err != nil {
		result.Error = "解析内核协议探测响应失败"
		return result, errors.New(result.Error)
	}
	result.ProtocolVerified = probeResp.OK
	result.LatencyMS = probeResp.LatencyMS
	result.ExitIP = probeResp.ExitIP
	result.OK = probeResp.OK
	if !result.OK {
		result.Error = "CF Mesh 真实链式协议验证未通过"
		return result, errors.New(result.Error)
	}
	return result, nil
}

var (
	cfMeshPingTimePattern = regexp.MustCompile(`time=([0-9]+(?:\.[0-9]+)?)\s*ms`)
	cfMeshPingSeqPattern  = regexp.MustCompile(`(?:icmp_)?seq=([0-9]+)`)
)

func (r *Runner) runCFMeshLatencyProbe(ctx context.Context, payload model.ProbeMeshLinkTaskPayload, targetAddr netip.Addr, result model.ProbeMeshLinkTaskResult) (model.ProbeMeshLinkTaskResult, error) {
	samples := payload.SampleCount
	if samples < 1 || samples > 10 {
		samples = 4
	}
	result.SampleCount = samples

	// Verify the target Mesh IP actually routes via CloudflareWARP before measuring
	// so we never accidentally report local/public latency as CF Mesh latency.
	ipFamilyFlag := "-4"
	if targetAddr.Is6() {
		ipFamilyFlag = "-6"
	}
	meshCIDR := strings.TrimSpace(payload.MeshCIDR)
	if meshCIDR == "" {
		meshCIDR = cfMeshDefaultCIDR
	}
	meshPrefix, _ := netip.ParsePrefix(meshCIDR)
	routeCtx, routeCancel := context.WithTimeout(ctx, 2*time.Second)
	_, detectedIface := r.detectCFMeshInterfaceIP(routeCtx, meshPrefix)
	routeOut, routeErr := r.runCFMeshCommand(routeCtx, "ip", ipFamilyFlag, "route", "get", targetAddr.String())
	routeCancel()
	if routeErr != nil {
		result.Error = fmt.Sprintf("目标 Mesh 地址 %s 当前无有效路由（请检查 CloudflareWARP 连接状态）", targetAddr.String())
		return result, errors.New(result.Error)
	}
	if dev := parseRouteGetDevice(routeOut); dev != "" && !isWarpInterface(dev, firstNonEmptyString(detectedIface, cfMeshDefaultInterface)) {
		result.Error = fmt.Sprintf("目标 Mesh 地址 %s 当前实际出接口为 %s（非 CloudflareWARP），已终止延迟测试", targetAddr.String(), dev)
		return result, errors.New(result.Error)
	}

	probeCtx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()

	var latencies []int64
	var failures []string

	if payload.TargetPort >= 1 && payload.TargetPort <= 65535 {
		result.Mode = "tcp"
		probeFn := r.cfMeshLatencyProbeFunc
		if probeFn == nil {
			probeFn = tcpProbeSamplesContext
		}
		latencies, failures = probeFn(probeCtx, targetAddr.String(), payload.TargetPort, samples, 150*time.Millisecond, 1500*time.Millisecond)
		result.TCPReachable = len(latencies) > 0
	} else {
		result.Mode = "icmp"
		if r.cfMeshLatencyProbeFunc != nil {
			latencies, failures = r.cfMeshLatencyProbeFunc(probeCtx, targetAddr.String(), 0, samples, 150*time.Millisecond, 1500*time.Millisecond)
		} else {
			// Send 1 warm-up ICMP echo on the same ICMP ID so Cloudflare Gateway's
			// stateful flow/policy cache is primed before formal steady-state sampling.
			latencies, failures = icmpProbeSamplesWithWarmup(probeCtx, targetAddr.String(), samples, 1, 150*time.Millisecond, 1500*time.Millisecond)
			if len(latencies) == 0 && len(failures) > 0 && strings.Contains(failures[0], "不允许执行 ICMP") {
				pingSamples, pingErr := r.pingCFMeshSamples(probeCtx, targetAddr, samples)
				if len(pingSamples) > 0 {
					latencies = pingSamples
					failures = nil
				} else if pingErr != nil {
					failures = []string{pingErr.Error()}
				}
			}
		}
	}

	applyCFMeshLatencyStats(&result, latencies, samples)
	if result.SuccessCount > 0 {
		result.OK = true
		return result, nil
	}
	if len(failures) > 0 {
		if failures[0] == "目标未响应" {
			result.Error = fmt.Sprintf("经 CF Mesh 探测 %s 无响应（丢包 100%%；请确认 Cloudflare Zero Trust 已开启 ICMP Proxy 且两端节点在线）", targetAddr.String())
		} else {
			result.Error = boundedCFMeshError(failures[0])
		}
	} else {
		result.Error = fmt.Sprintf("经 CF Mesh 探测 %s 无响应（丢包 100%%；请确认 Cloudflare Zero Trust 已开启 ICMP Proxy 且两端节点在线）", targetAddr.String())
	}
	return result, errors.New(result.Error)
}

func (r *Runner) pingCFMeshSamples(ctx context.Context, targetAddr netip.Addr, samples int) ([]int64, error) {
	// Send samples+1 packets on the same ping PID/ICMP ID and discard icmp_seq=1
	// (the cold-start flow-setup warm-up packet) so stats reflect steady-state RTT.
	totalCount := samples + 1
	args := []string{"-n", "-c", strconv.Itoa(totalCount), "-W", "2", "-i", "0.2"}
	if targetAddr.Is6() {
		args = append([]string{"-6"}, args...)
	} else {
		args = append([]string{"-4"}, args...)
	}
	args = append(args, targetAddr.String())
	out, err := r.runCFMeshCommand(ctx, "ping", args...)
	latencies := make([]int64, 0, samples)
	sawSeq := false
	for _, line := range strings.Split(out, "\n") {
		tm := cfMeshPingTimePattern.FindStringSubmatch(line)
		if len(tm) < 2 {
			continue
		}
		if sm := cfMeshPingSeqPattern.FindStringSubmatch(line); len(sm) >= 2 {
			sawSeq = true
			if sm[1] == "1" {
				// Discard the warm-up packet.
				continue
			}
		}
		v, parseErr := strconv.ParseFloat(tm[1], 64)
		if parseErr != nil {
			continue
		}
		ms := int64(v + 0.5)
		if ms < 1 && v > 0 {
			ms = 1
		}
		latencies = append(latencies, ms)
	}
	if !sawSeq && len(latencies) > samples {
		latencies = latencies[1:]
	}
	if len(latencies) > samples {
		latencies = latencies[:samples]
	}
	if len(latencies) == 0 {
		if err != nil {
			return nil, fmt.Errorf("经 CF Mesh ping %s 失败: %s", targetAddr.String(), boundedCFMeshError(out))
		}
		return nil, fmt.Errorf("经 CF Mesh ping %s 无响应", targetAddr.String())
	}
	return latencies, nil
}

func applyCFMeshLatencyStats(res *model.ProbeMeshLinkTaskResult, latencies []int64, total int) {
	res.SampleCount = total
	res.SuccessCount = len(latencies)
	if total > 0 {
		loss := float64(total-len(latencies)) * 100 / float64(total)
		res.LossRate = float64(int(loss*10+0.5)) / 10
	}
	if len(latencies) == 0 {
		return
	}
	res.SamplesMS = append([]int64(nil), latencies...)
	minV, maxV := latencies[0], latencies[0]
	var sum int64
	var diffSum int64
	for i, v := range latencies {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		sum += v
		if i > 0 {
			diff := v - latencies[i-1]
			if diff < 0 {
				diff = -diff
			}
			diffSum += diff
		}
	}
	n := int64(len(latencies))
	avg := (sum + n/2) / n
	res.MinLatencyMS = minV
	res.MaxLatencyMS = maxV
	res.AvgLatencyMS = avg
	res.LatencyMS = avg
	if len(latencies) > 1 {
		d := int64(len(latencies) - 1)
		res.JitterMS = (diffSum + d/2) / d
	}
}

func (r *Runner) detectCFMeshInterfaceIP(ctx context.Context, prefix netip.Prefix) (string, string) {
	if out, err := r.runCFMeshCommand(ctx, "ip", "-4", "-o", "addr", "show"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			iface := fields[1]
			for _, f := range fields[2:] {
				if strings.Contains(f, "/") {
					if p, err := netip.ParsePrefix(f); err == nil && prefix.Contains(p.Addr().Unmap()) {
						return p.Addr().Unmap().String(), iface
					}
				}
			}
		}
	}
	return "", ""
}

func (r *Runner) detectCFMeshInterfaceIPv6(ctx context.Context, ifaceName string) string {
	targetIface := firstNonEmptyString(strings.TrimSpace(ifaceName), cfMeshDefaultInterface)
	out, err := r.runCFMeshCommand(ctx, "ip", "-6", "-o", "addr", "show", "dev", targetIface)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		for _, f := range strings.Fields(line) {
			if !strings.Contains(f, "/") {
				continue
			}
			p, parseErr := netip.ParsePrefix(f)
			if parseErr != nil {
				continue
			}
			addr := p.Addr().Unmap()
			if addr.Is6() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() && !addr.IsUnspecified() {
				return addr.String()
			}
		}
	}
	return ""
}

func (r *Runner) detectExistingVPNInterfaces(ctx context.Context) []string {
	out, err := r.runCFMeshCommand(ctx, "ip", "-o", "link", "show")
	if err != nil {
		return nil
	}
	var vpns []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(line, ":")
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[1])
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "wg") || strings.HasPrefix(lower, "tailscale") || strings.HasPrefix(lower, "zt") || strings.HasPrefix(lower, "tun") || strings.HasPrefix(lower, "cloudflare") {
			if !seen[name] {
				seen[name] = true
				vpns = append(vpns, name)
			}
		}
	}
	return vpns
}

func (r *Runner) verifyCFMeshDNS(ctx context.Context) bool {
	if r.cfMeshExec != nil {
		return true
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(resolveCtx, "cloudflare.com")
	return err == nil
}

var warpVersionPattern = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)`)

func parseWarpVersion(output string) string {
	if m := warpVersionPattern.FindStringSubmatch(output); len(m) > 1 {
		return m[1]
	}
	return strings.TrimSpace(output)
}

func parseWarpRegistration(output string) (registered bool, org string, deviceID string) {
	lower := strings.ToLower(output)
	if strings.Contains(lower, "missing") || strings.Contains(lower, "not registered") || strings.Contains(lower, "no registration") {
		return false, "", ""
	}
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch {
		case strings.Contains(key, "organization"):
			org = val
		case strings.Contains(key, "device id") || key == "id":
			deviceID = val
		case strings.Contains(key, "account type"):
			if val != "" {
				registered = true
			}
		}
	}
	if org != "" || deviceID != "" {
		registered = true
	}
	return registered, org, deviceID
}

func parseWarpConnected(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.Contains(lower, "status update:") && strings.Contains(lower, "connected") && !strings.Contains(lower, "disconnected") {
			return true
		}
		if strings.Contains(lower, `"status"`) && strings.Contains(lower, `"connected"`) {
			return true
		}
	}
	return false
}

func defaultRouteNotHijackedByWarp(routeTable string) bool {
	for _, line := range strings.Split(routeTable, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "default ") || strings.HasPrefix(trimmed, "0.0.0.0/0 ") || strings.HasPrefix(trimmed, "::/0 ") {
			if strings.Contains(strings.ToLower(trimmed), "cloudflarewarp") {
				return false
			}
		}
	}
	return true
}

func hasFailClosedMeshRoute(routeTable, meshCIDR string) bool {
	for _, line := range strings.Split(routeTable, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "unreachable" && fields[1] == meshCIDR {
			return true
		}
	}
	return false
}

func detectMeshCIDRRouteConflict(routeTable string, meshPrefix netip.Prefix) string {
	if !meshPrefix.IsValid() {
		return ""
	}
	for _, line := range strings.Split(routeTable, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[0] == "default" || fields[0] == "unreachable" || fields[0] == "blackhole" {
			continue
		}
		p, err := netip.ParsePrefix(fields[0])
		if err != nil || !p.IsValid() || p.Bits() == 0 {
			continue
		}
		if p.Overlaps(meshPrefix) && !strings.Contains(strings.ToLower(line), "cloudflarewarp") {
			return fmt.Sprintf("本机路由表已有冲突网段 %s（%s），可能与 CF Mesh 网段 %s 冲突", p.String(), strings.TrimSpace(line), meshPrefix.String())
		}
	}
	return ""
}

func meshRoutePointsToWarp(routeTable string, meshPrefix netip.Prefix, ifaceName string) bool {
	if ifaceName == "" {
		ifaceName = cfMeshDefaultInterface
	}
	needle := strings.ToLower(ifaceName)
	for _, line := range strings.Split(routeTable, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] == "default" || fields[0] == "unreachable" {
			continue
		}
		if !strings.Contains(strings.ToLower(line), needle) {
			continue
		}
		if p, err := netip.ParsePrefix(fields[0]); err == nil && p.Overlaps(meshPrefix) {
			return true
		}
	}
	return false
}

type cfMeshRouteBaseline struct {
	ipv4Active         bool
	ipv6Active         bool
	controllerDialAddr string
	controllerIPv4s    []netip.Addr
	controllerIPv6s    []netip.Addr
}

type cfMeshRouteCheckResult struct {
	ok                    bool
	defaultRouteIntact    bool
	controllerRouteIntact bool
	publicIPv4RouteIntact bool
	publicIPv6RouteIntact bool
	meshRouteIntact       bool
	errMsg                string
}

func (r *Runner) hasIPFamilyDefaultRoute(ctx context.Context, family int, fallbackV4Table string) bool {
	flag := "-4"
	if family == 6 {
		flag = "-6"
	}
	if out, err := r.runCFMeshCommand(ctx, "ip", flag, "route", "show", "default"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "default ") || strings.HasPrefix(trimmed, "0.0.0.0/0 ") || strings.HasPrefix(trimmed, "::/0 ") {
				return true
			}
		}
	}
	if family == 4 && fallbackV4Table != "" {
		for _, line := range strings.Split(fallbackV4Table, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "default ") || strings.HasPrefix(trimmed, "0.0.0.0/0 ") {
				return true
			}
		}
	}
	return false
}

func (r *Runner) cfMeshControllerEndpoint() (host string, dialAddr string) {
	cfg := r.config.Load()
	if cfg == nil {
		return "", ""
	}
	if raw := strings.TrimSpace(cfg.ControllerAddr); raw != "" {
		if h, p, err := net.SplitHostPort(raw); err == nil && h != "" && p != "" {
			return h, net.JoinHostPort(h, p)
		}
		if addr, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
			return addr.Unmap().String(), net.JoinHostPort(addr.Unmap().String(), "443")
		}
	}
	if rawURL := strings.TrimSpace(cfg.ControllerURL); rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			port := u.Port()
			if port == "" {
				if strings.EqualFold(u.Scheme, "http") {
					port = "80"
				} else {
					port = "443"
				}
			}
			return u.Hostname(), net.JoinHostPort(u.Hostname(), port)
		}
	}
	return "", ""
}

func (r *Runner) resolveCFMeshHostIPs(ctx context.Context, host string) []netip.Addr {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}
	}
	if r.cfMeshResolveIP != nil {
		addrs, err := r.cfMeshResolveIP(ctx, host)
		if err != nil {
			return nil
		}
		out := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			if a.IsValid() {
				out = append(out, a.Unmap())
			}
		}
		return out
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func (r *Runner) captureCFMeshRouteBaseline(ctx context.Context) cfMeshRouteBaseline {
	v4Table, _ := r.runCFMeshCommand(ctx, "ip", "-4", "route", "show")
	ipv6Active := r.hasIPFamilyDefaultRoute(ctx, 6, "")
	if ipv6Active {
		if out, err := r.runCFMeshCommand(ctx, "ip", "-6", "route", "get", cfMeshPublicProbeIPv6); err != nil || parseRouteGetDevice(out) == "" {
			ipv6Active = false
		}
	}
	b := cfMeshRouteBaseline{
		ipv4Active: r.hasIPFamilyDefaultRoute(ctx, 4, v4Table),
		ipv6Active: ipv6Active,
	}
	host, dialAddr := r.cfMeshControllerEndpoint()
	b.controllerDialAddr = dialAddr
	for _, ip := range r.resolveCFMeshHostIPs(ctx, host) {
		if ip.Is4() {
			b.controllerIPv4s = append(b.controllerIPv4s, ip)
		} else if ip.Is6() {
			b.controllerIPv6s = append(b.controllerIPv6s, ip)
		}
	}
	return b
}

func (r *Runner) verifyCFMeshActualRoutes(
	ctx context.Context,
	meshPrefix netip.Prefix,
	meshIP string,
	ifaceName string,
	routeOutV4 string,
	baseline *cfMeshRouteBaseline,
) cfMeshRouteCheckResult {
	res := cfMeshRouteCheckResult{
		defaultRouteIntact:    defaultRouteNotHijackedByWarp(routeOutV4),
		controllerRouteIntact: true,
		publicIPv4RouteIntact: true,
		publicIPv6RouteIntact: true,
	}
	var b cfMeshRouteBaseline
	if baseline != nil {
		b = *baseline
	} else {
		b = r.captureCFMeshRouteBaseline(ctx)
	}
	meshIface := firstNonEmptyString(ifaceName, cfMeshDefaultInterface)

	if !res.defaultRouteIntact {
		res.errMsg = "主路由表 IPv4 默认路由被 CloudflareWARP 覆盖"
		return res
	}
	if b.ipv6Active {
		if v6Def, err := r.runCFMeshCommand(ctx, "ip", "-6", "route", "show", "default"); err == nil && !defaultRouteNotHijackedByWarp(v6Def) {
			res.defaultRouteIntact = false
			res.publicIPv6RouteIntact = false
			res.errMsg = "主路由表 IPv6 默认路由被 CloudflareWARP 覆盖"
			return res
		}
	}

	// Verify actual kernel policy-routing decision (`ip route get`) for public IPv4.
	if b.ipv4Active {
		out, err := r.runCFMeshCommand(ctx, "ip", "-4", "route", "get", cfMeshPublicProbeIPv4)
		dev := parseRouteGetDevice(out)
		if err != nil || dev == "" || isWarpInterface(dev, meshIface) {
			res.publicIPv4RouteIntact = false
			res.defaultRouteIntact = false
			if isWarpInterface(dev, meshIface) {
				res.errMsg = fmt.Sprintf("IPv4 公网探测地址（%s）实际路由被策略路由劫持至 %s", cfMeshPublicProbeIPv4, dev)
			} else {
				res.errMsg = fmt.Sprintf("IPv4 公网探测地址（%s）实际路由查询失败", cfMeshPublicProbeIPv4)
			}
			return res
		}
	}

	// Verify actual kernel policy-routing decision (`ip -6 route get`) for public IPv6.
	if b.ipv6Active {
		out, err := r.runCFMeshCommand(ctx, "ip", "-6", "route", "get", cfMeshPublicProbeIPv6)
		dev := parseRouteGetDevice(out)
		if err != nil || dev == "" || isWarpInterface(dev, meshIface) {
			res.publicIPv6RouteIntact = false
			res.defaultRouteIntact = false
			if isWarpInterface(dev, meshIface) {
				res.errMsg = fmt.Sprintf("IPv6 公网探测地址（%s）实际路由被策略路由劫持至 %s", cfMeshPublicProbeIPv6, dev)
			} else {
				res.errMsg = fmt.Sprintf("IPv6 公网探测地址（%s）实际路由查询失败", cfMeshPublicProbeIPv6)
			}
			return res
		}
	}

	// Verify actual kernel policy-routing decision for Controller IPv4 & IPv6 addresses.
	if b.ipv4Active {
		for _, ctrlIP := range b.controllerIPv4s {
			out, err := r.runCFMeshCommand(ctx, "ip", "-4", "route", "get", ctrlIP.String())
			dev := parseRouteGetDevice(out)
			if err != nil || dev == "" || isWarpInterface(dev, meshIface) {
				res.controllerRouteIntact = false
				if isWarpInterface(dev, meshIface) {
					res.errMsg = fmt.Sprintf("主控 IPv4 地址（%s）实际路由被策略路由劫持至 %s", ctrlIP.String(), dev)
				} else {
					res.errMsg = fmt.Sprintf("主控 IPv4 地址（%s）实际路由查询失败", ctrlIP.String())
				}
				return res
			}
		}
	}
	if b.ipv6Active {
		for _, ctrlIP := range b.controllerIPv6s {
			out, err := r.runCFMeshCommand(ctx, "ip", "-6", "route", "get", ctrlIP.String())
			dev := parseRouteGetDevice(out)
			if err != nil || dev == "" || isWarpInterface(dev, meshIface) {
				res.controllerRouteIntact = false
				if isWarpInterface(dev, meshIface) {
					res.errMsg = fmt.Sprintf("主控 IPv6 地址（%s）实际路由被策略路由劫持至 %s", ctrlIP.String(), dev)
				} else {
					res.errMsg = fmt.Sprintf("主控 IPv6 地址（%s）实际路由查询失败", ctrlIP.String())
				}
				return res
			}
		}
	}

	// Verify actual kernel route for a peer IP inside meshCIDR points to CloudflareWARP.
	probeMeshIP := pickMeshCIDRProbeIP(meshPrefix, meshIP)
	if probeMeshIP != "" {
		out, err := r.runCFMeshCommand(ctx, "ip", "-4", "route", "get", probeMeshIP)
		dev := parseRouteGetDevice(out)
		if err == nil && isWarpInterface(dev, meshIface) {
			res.meshRouteIntact = true
		} else {
			res.meshRouteIntact = false
			res.errMsg = fmt.Sprintf("Mesh 网段探测地址（%s）实际路由未指向 %s（当前出接口：%s）", probeMeshIP, meshIface, firstNonEmptyString(dev, "无"))
			return res
		}
	} else {
		res.meshRouteIntact = meshRoutePointsToWarp(routeOutV4, meshPrefix, ifaceName)
		if !res.meshRouteIntact {
			res.errMsg = "目标 Mesh 网段未指向 CloudflareWARP 接口"
			return res
		}
	}

	res.ok = res.defaultRouteIntact && res.controllerRouteIntact && res.publicIPv4RouteIntact && res.publicIPv6RouteIntact && res.meshRouteIntact
	return res
}

func (r *Runner) cfMeshCheckControllerDial(ctx context.Context, dialAddr string) error {
	if r.cfMeshDialController != nil {
		return r.cfMeshDialController(ctx, dialAddr)
	}
	if strings.TrimSpace(dialAddr) == "" {
		return nil
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func parseRouteGetDevice(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				return strings.TrimSpace(fields[i+1])
			}
		}
	}
	return ""
}

func isWarpInterface(dev, meshIface string) bool {
	dev = strings.TrimSpace(dev)
	if dev == "" {
		return false
	}
	if meshIface != "" && strings.EqualFold(dev, meshIface) {
		return true
	}
	return strings.Contains(strings.ToLower(dev), "cloudflarewarp")
}

func pickMeshCIDRProbeIP(prefix netip.Prefix, selfIP string) string {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return ""
	}
	candidate := prefix.Masked().Addr().Next()
	if !prefix.Contains(candidate) {
		return ""
	}
	if candidate.String() == strings.TrimSpace(selfIP) {
		next := candidate.Next()
		if prefix.Contains(next) {
			candidate = next
		}
	}
	return candidate.String()
}

func detectOSCodename() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "VERSION_CODENAME=") {
			return strings.Trim(strings.TrimPrefix(line, "VERSION_CODENAME="), `"'`)
		}
	}
	return ""
}

func validCodename(codename string) bool {
	if codename == "" || len(codename) > 32 {
		return false
	}
	for _, r := range codename {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

func fetchHTTPSBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if !strings.HasPrefix(rawURL, "https://") {
		return nil, errors.New("only HTTPS URLs are allowed")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func boundedCFMeshError(msg string) string {
	msg = strings.TrimSpace(redact.Text(msg))
	if len(msg) > cfMeshMaxErrorLen {
		msg = msg[:cfMeshMaxErrorLen]
	}
	return msg
}
