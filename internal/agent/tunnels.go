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
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/core"
	"github.com/OboardProject/oboard-agent/internal/model"
	"golang.org/x/crypto/ssh"
)

const (
	tunnelsCurrent             = "tunnels.json"
	tunnelsLastGood            = "tunnels.last-good.json"
	tunnelsDir                 = "tunnels"
	managedSSHUser             = "oboard_tunnel"
	managedSSHHome             = "/var/lib/oboard-ssh"
	managedSSHReadyTimeout     = 150 * time.Second
	wireGuardHandshakeTimeout  = 40 * time.Second
	wireGuardHandshakeMaxAge   = 3 * time.Minute
	wireGuardPeerServiceWindow = 35 * time.Second
	// managedSSHProcessName is the process identity of the managed tunnel
	// sshd: the host sshd binary is executed through a same-named symlink so
	// comm, argv[0], and the sshd proctitle all identify the daemon as
	// OBoard-owned while the link keeps resolving to the host's real sshd.
	managedSSHProcessName = "oboard-sshd"
)

type sshTunnelConfig struct {
	ManagedPair      bool     `json:"managed_pair"`
	Role             string   `json:"role"`
	User             string   `json:"user"`
	KeyPath          string   `json:"key_path"`
	ClientPrivateKey string   `json:"client_private_key"`
	AuthorizedKey    string   `json:"authorized_key"`
	PermitOpen       string   `json:"permit_open"`
	ServerPort       int      `json:"server_port"`
	LocalForward     string   `json:"local_forward"`
	RemoteForward    string   `json:"remote_forward"`
	ExtraArgs        []string `json:"extra_args"`
	ManagedBy        string   `json:"managed_by"`
	PathID           int64    `json:"path_id"`
	StepID           int64    `json:"step_id"`
}

type tunnelApplyResult struct {
	Version      int64             `json:"version"`
	Unchanged    bool              `json:"unchanged,omitempty"`
	Applied      int               `json:"applied"`
	WireGuard    int               `json:"wireguard"`
	SSH          int               `json:"ssh"`
	Capabilities map[string]bool   `json:"capabilities"`
	Warnings     []string          `json:"warnings,omitempty"`
	Tunnels      map[string]string `json:"tunnels,omitempty"`
	MTUs         map[string]int    `json:"mtus,omitempty"`
}

type tunnelVerifyEntry struct {
	TunnelID      int64    `json:"tunnel_id"`
	Type          string   `json:"type"`
	Interface     string   `json:"interface,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	RouteDev      string   `json:"route_dev,omitempty"`
	Handshake     string   `json:"handshake,omitempty"`
	PeerServices  []string `json:"peer_services,omitempty"`
	SkippedChecks []string `json:"skipped_checks,omitempty"`
}

type tunnelVerifyResult struct {
	Version int64               `json:"version"`
	Checked int                 `json:"checked"`
	Entries []tunnelVerifyEntry `json:"entries,omitempty"`
}

// managedSSHIdentity bundles the names the managed tunnel SSH machinery uses
// on this runner. In standard mode they are the fixed OBoard names; in stealth
// mode they come from the generated identity so no process, user, or path
// carries an OBoard marker.
type managedSSHIdentity struct {
	User        string
	Home        string
	ProcessName string
	PidPrefix   string // /run prefix for the sshd PidFile directive
	SSHName     string // symlink name for the ssh client
}

func (r *Runner) managedSSHIdentity() managedSSHIdentity {
	if r.stealthOn() {
		if id := r.Config().Stealth.Identity; id.SshdName != "" {
			return managedSSHIdentity{
				User:        id.SshName,
				Home:        filepath.Join("/var/lib", id.SshName),
				ProcessName: id.SshdName,
				PidPrefix:   filepath.Join("/run", id.SshdName),
				SSHName:     id.SshName,
			}
		}
	}
	return managedSSHIdentity{
		User:        managedSSHUser,
		Home:        managedSSHHome,
		ProcessName: managedSSHProcessName,
		PidPrefix:   filepath.Join("/run", managedSSHProcessName),
		SSHName:     "ssh",
	}
}

// tunnelRuntimeDir returns the tmpfs directory that holds plaintext runtime
// artifacts (sshd config and host key, ssh client key, WireGuard configs) in
// stealth mode. The second return is false in standard mode, where artifacts
// keep living inside the private tunnels state directory as before.
func (r *Runner) tunnelRuntimeDir() (string, bool) {
	if !r.stealthOn() {
		return "", false
	}
	id := r.Config().Stealth.Identity
	return filepath.Join("/run", id.StagingPrefix+"-tun"), true
}

// writeTunnelArtifact writes a plaintext runtime artifact: into the tmpfs
// runtime directory in stealth mode, or beside the other tunnel files in the
// private state directory otherwise.
func (r *Runner) writeTunnelArtifact(dir, name string, data []byte, perm os.FileMode) (string, error) {
	if runtimeDir, ok := r.tunnelRuntimeDir(); ok {
		if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
			return "", err
		}
		path := filepath.Join(runtimeDir, name)
		if err := atomicWriteFile(path, data, perm); err != nil {
			return "", err
		}
		return path, nil
	}
	path := filepath.Join(dir, name)
	if err := atomicWriteFile(path, data, perm); err != nil {
		return "", err
	}
	return path, nil
}

// tunnelArtifactPath resolves a runtime artifact path for reading or removal.
func (r *Runner) tunnelArtifactPath(dir, name string) string {
	if runtimeDir, ok := r.tunnelRuntimeDir(); ok {
		return filepath.Join(runtimeDir, name)
	}
	return filepath.Join(dir, name)
}

func (r *Runner) applyTunnels(plan model.TunnelPlan) (tunnelApplyResult, error) {
	r.tunnelLifecycleMu.Lock()
	defer r.tunnelLifecycleMu.Unlock()
	result := tunnelApplyResult{Version: plan.Version, Capabilities: detectTunnelCapabilities(), Tunnels: map[string]string{}, MTUs: map[string]int{}}
	desiredState, err := tunnelDesiredStateID(plan)
	if err != nil {
		return result, err
	}
	if desiredState != "" && desiredState == r.tunnelDesiredState && r.wireGuardTunnelsCurrent(plan.Tunnels) {
		result.Unchanged = true
		return result, nil
	}
	stateDir := r.stateDir()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return tunnelApplyResult{}, err
	}
	if _, err := r.preflightTunnels(plan.Tunnels); err != nil {
		return result, err
	}
	result.Capabilities = r.tunnelCapabilitiesForPlan(plan.Tunnels)
	current := r.statePath(tunnelsCurrent)
	backup := r.statePath(tunnelsLastGood)
	if b, err := r.stateReadPath(current); err == nil {
		if err := r.stateWritePath(backup, b, 0o600); err != nil {
			return result, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, err
	} else if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	data, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return result, err
	}
	r.tunnelDesiredState = ""
	if err := r.applyTunnelSet(plan.Tunnels, &result); err != nil {
		if rollbackErr := r.restoreLastGoodTunnels(backup); rollbackErr != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("restore last-good tunnels: %v", rollbackErr))
		}
		return result, err
	}
	if err := r.stateWritePath(current, data, 0o600); err != nil {
		if rollbackErr := r.restoreLastGoodTunnels(backup); rollbackErr != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("restore last-good tunnels: %v", rollbackErr))
		}
		return result, err
	}
	r.tunnelDesiredState = desiredState
	return result, nil
}

func (r *Runner) restoreTunnelsSnapshot(previous []byte, hadPrevious bool) error {
	r.tunnelLifecycleMu.Lock()
	defer r.tunnelLifecycleMu.Unlock()
	current := r.statePath(tunnelsCurrent)
	caps := detectTunnelCapabilities()
	if !hadPrevious || len(bytes.TrimSpace(previous)) == 0 {
		result := tunnelApplyResult{Capabilities: caps, Tunnels: map[string]string{}, MTUs: map[string]int{}}
		r.tunnelDesiredState = ""
		applyErr := r.applyTunnelSet(nil, &result)
		removeErr := os.Remove(current)
		if errors.Is(removeErr, os.ErrNotExist) {
			removeErr = nil
		}
		return errors.Join(applyErr, removeErr)
	}
	var plan model.TunnelPlan
	if err := json.Unmarshal(previous, &plan); err != nil {
		return err
	}
	caps = r.tunnelCapabilitiesForPlan(plan.Tunnels)
	result := tunnelApplyResult{Version: plan.Version, Capabilities: caps, Tunnels: map[string]string{}, MTUs: map[string]int{}}
	r.tunnelDesiredState = ""
	if err := r.applyTunnelSet(plan.Tunnels, &result); err != nil {
		return err
	}
	if err := r.stateWritePath(current, previous, 0o600); err != nil {
		return err
	}
	if desiredState, err := tunnelDesiredStateID(plan); err == nil {
		r.tunnelDesiredState = desiredState
	}
	return nil
}

func (r *Runner) restoreManagedTunnelsOnStartup() error {
	b, err := r.stateRead(tunnelsCurrent)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var plan model.TunnelPlan
	if err := json.Unmarshal(b, &plan); err != nil {
		return err
	}
	_, err = r.applyTunnels(plan)
	return err
}

func (r *Runner) restoreLastGoodTunnels(path string) error {
	caps := detectTunnelCapabilities()
	b, err := r.stateReadPath(path)
	if errors.Is(err, os.ErrNotExist) {
		result := tunnelApplyResult{Capabilities: caps, Tunnels: map[string]string{}, MTUs: map[string]int{}}
		return r.applyTunnelSet(nil, &result)
	}
	if err != nil {
		return err
	}
	var plan model.TunnelPlan
	if err := json.Unmarshal(b, &plan); err != nil {
		return err
	}
	caps = r.tunnelCapabilitiesForPlan(plan.Tunnels)
	result := tunnelApplyResult{Version: plan.Version, Capabilities: caps, Tunnels: map[string]string{}, MTUs: map[string]int{}}
	return r.applyTunnelSet(plan.Tunnels, &result)
}

// tunnelCapabilitiesForPlan turns a successful WireGuard preflight into the
// capability used by the mutating apply and rollback paths. Passive module
// discovery can miss kernels with WireGuard built in, while an rtnetlink probe
// still proves that the interface type is available.
func (r *Runner) tunnelCapabilitiesForPlan(tunnels []model.Tunnel) map[string]bool {
	caps := detectTunnelCapabilities()
	needsWireGuard := false
	for _, tunnel := range tunnels {
		if tunnel.Type == model.TunnelTypeWireGuard {
			needsWireGuard = true
			break
		}
	}
	if needsWireGuard {
		if r.wireGuardKernelCheck != nil {
			caps["wireguard"] = true
			caps["wireguard_kernel"] = true
		} else if _, err := r.checkWireGuardKernelSupport(); err == nil {
			caps["wireguard"] = caps["wg"] && caps["wg_quick"] && caps["ip"]
			caps["wireguard_kernel"] = true
		}
	}
	return caps
}

func detectTunnelCapabilities() map[string]bool {
	_, wgQuickErr := exec.LookPath("wg-quick")
	_, wgErr := exec.LookPath("wg")
	_, ipErr := exec.LookPath("ip")
	_, sshErr := exec.LookPath("ssh")
	wgKernel := wireGuardKernelSupportedPassive()
	return map[string]bool{
		"wireguard":        runtime.GOOS == "linux" && wgQuickErr == nil && wgErr == nil && ipErr == nil && wgKernel,
		"wireguard_kernel": wgKernel,
		"wg":               wgErr == nil,
		"wg_quick":         wgQuickErr == nil,
		"ip":               ipErr == nil,
		"ssh":              sshErr == nil,
		"ssh_server":       sshServerBinary() != "",
		"linux":            runtime.GOOS == "linux",
	}
}

func wireGuardKernelSupportedPassive() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		return true
	}
	if b, err := os.ReadFile("/proc/modules"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "wireguard" {
				return true
			}
		}
	}
	if relBytes, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		release := strings.TrimSpace(string(relBytes))
		if release != "" && !strings.ContainsAny(release, "/\\") {
			for _, file := range []string{"modules.builtin", "modules.dep"} {
				// #nosec G304 -- release comes from /proc/sys/kernel/osrelease and is checked for path separators.
				if content, readErr := os.ReadFile(filepath.Join("/lib/modules", release, file)); readErr == nil {
					if strings.Contains(string(content), "wireguard.ko") {
						return true
					}
				}
			}
		}
	}
	return false
}

func (r *Runner) checkWireGuardKernelSupport() (string, error) {
	if r.wireGuardKernelCheck != nil {
		return r.wireGuardKernelCheck()
	}
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("WireGuard 隧道仅支持 Linux（当前系统：%s）", runtime.GOOS)
	}
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		return "sysfs_module", nil
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return "", errors.New("缺少 ip 命令（iproute2），无法检测 WireGuard 内核支持")
	}
	var suffix [3]byte
	_, _ = rand.Read(suffix[:])
	probeIface := "obwchk" + hex.EncodeToString(suffix[:])
	if err := runCommand(10*time.Second, "ip", "link", "add", "dev", probeIface, "type", "wireguard"); err != nil {
		return "", fmt.Errorf("内核不支持或未启用 wireguard（%v）；请确认主机内核已启用 wireguard 模块（Linux 5.6+ 或安装对应内核模块），容器环境需由宿主机开启 WireGuard 支持", err)
	}
	_ = runCommand(10*time.Second, "ip", "link", "del", "dev", probeIface)
	return "rtnetlink_probe", nil
}

// preflightTunnels verifies all tunnel prerequisites (configuration validity,
// required host binaries, and WireGuard kernel support) before any host routing
// or core configuration is mutated. Agent never invokes system package managers
// or widens its service privileges; missing packages fail fast with an explicit
// manual install command.
func (r *Runner) preflightTunnels(tunnels []model.Tunnel) (map[string]any, error) {
	if r.tunnelPreflightCheck != nil {
		return r.tunnelPreflightCheck(tunnels)
	}
	if len(tunnels) == 0 {
		return map[string]any{"tunnels": 0, "skipped": true}, nil
	}
	needWireGuard, needSSHClient, needSSHServer := false, false, false
	for _, tunnel := range tunnels {
		if err := core.ValidateTunnelConfig(tunnel); err != nil {
			return nil, err
		}
		if strings.TrimSpace(tunnel.TargetEndpoint) != "" {
			if err := core.ValidateTunnelEndpoint(tunnel.TargetEndpoint); err != nil {
				return nil, err
			}
		}
		switch tunnel.Type {
		case model.TunnelTypeWireGuard:
			needWireGuard = true
		case model.TunnelTypeSSH:
			cfg := parseSSHTunnelConfig(tunnel.ConfigJSON)
			if cfg.ManagedPair && cfg.Role == "server" {
				needSSHServer = true
			} else {
				needSSHClient = true
				if strings.TrimSpace(tunnel.TargetEndpoint) == "" {
					return nil, fmt.Errorf("ssh tunnel %q requires target_endpoint", tunnel.Name)
				}
			}
		default:
			return nil, fmt.Errorf("unsupported tunnel type %q", tunnel.Type)
		}
	}
	distro := detectDistroInfo()
	summary := map[string]any{
		"tunnels":             len(tunnels),
		"wireguard_required":  needWireGuard,
		"ssh_client_required": needSSHClient,
		"ssh_server_required": needSSHServer,
		"package_manager":     distro.PackageManager,
	}
	if needWireGuard {
		if r.wireGuardKernelCheck == nil {
			if runtime.GOOS != "linux" {
				return summary, fmt.Errorf("WireGuard 隧道前置检查失败：仅支持 Linux（当前系统：%s）", runtime.GOOS)
			}
			if os.Geteuid() != 0 {
				return summary, errors.New("WireGuard 隧道前置检查失败：配置 WireGuard 接口需要 root/CAP_NET_ADMIN 权限")
			}
		}
		var missing []string
		_, wgErr := exec.LookPath("wg")
		_, wgQuickErr := exec.LookPath("wg-quick")
		_, ipErr := exec.LookPath("ip")
		summary["wg_available"] = wgErr == nil
		summary["wg_quick_available"] = wgQuickErr == nil
		summary["ip_available"] = ipErr == nil
		if wgErr != nil {
			missing = append(missing, "wg")
		}
		if wgQuickErr != nil {
			missing = append(missing, "wg-quick")
		}
		if ipErr != nil {
			missing = append(missing, "ip")
		}
		if len(missing) > 0 {
			hint := manualTunnelInstallHint(distro.PackageManager, "wireguard")
			return summary, fmt.Errorf("WireGuard 隧道前置检查失败：缺少命令 %s；Agent 受安全沙箱限制不会自动安装系统软件包，请在主机终端手动执行：%s", strings.Join(missing, "、"), hint)
		}
		kernelSource, err := r.checkWireGuardKernelSupport()
		if err != nil {
			summary["wireguard_kernel"] = false
			return summary, fmt.Errorf("WireGuard 隧道前置检查失败：%w", err)
		}
		summary["wireguard_kernel"] = true
		summary["wireguard_kernel_source"] = kernelSource
	}
	if needSSHClient {
		_, sshErr := exec.LookPath("ssh")
		summary["ssh_available"] = sshErr == nil
		if sshErr != nil {
			hint := manualTunnelInstallHint(distro.PackageManager, "ssh_client")
			return summary, fmt.Errorf("SSH 隧道前置检查失败：缺少 ssh 客户端；Agent 受安全沙箱限制不会自动安装系统软件包，请在主机终端手动执行：%s", hint)
		}
	}
	if needSSHServer {
		sshdAvailable := sshServerBinary() != ""
		summary["sshd_available"] = sshdAvailable
		if !sshdAvailable {
			hint := manualTunnelInstallHint(distro.PackageManager, "ssh_server")
			return summary, fmt.Errorf("SSH 隧道前置检查失败：缺少 sshd 服务端；Agent 受安全沙箱限制不会自动安装系统软件包，请在主机终端手动执行：%s", hint)
		}
		hostKeyPath := filepath.Join(r.stateDirPath(tunnelsDir), "sshd-host-ed25519")
		if _, err := r.stateReadPath(hostKeyPath); errors.Is(err, os.ErrNotExist) {
			if _, keygenErr := exec.LookPath("ssh-keygen"); keygenErr != nil {
				hint := manualTunnelInstallHint(distro.PackageManager, "ssh_server")
				return summary, fmt.Errorf("SSH 隧道前置检查失败：缺少 ssh-keygen；请在主机终端手动执行：%s", hint)
			}
		}
	}
	return summary, nil
}

func manualTunnelInstallHint(packageManager, kind string) string {
	name, args, _, err := tunnelPackageInstallCommand(packageManager, kind)
	if err != nil {
		switch kind {
		case "wireguard":
			return "使用系统包管理器安装 wireguard-tools（并确保已安装 iproute2）"
		case "ssh_client":
			return "使用系统包管理器安装 openssh-client"
		case "ssh_server":
			return "使用系统包管理器安装 openssh-server"
		default:
			return "使用系统包管理器安装所需隧道依赖"
		}
	}
	cmd := name + " " + strings.Join(args, " ")
	if packageManager == "apt" {
		return "apt-get update && " + cmd
	}
	return cmd
}

func tunnelPackageInstallCommand(packageManager, kind string) (string, []string, []string, error) {
	packages := map[string]map[string]string{
		"apk":    {"wireguard": "wireguard-tools", "ssh_client": "openssh-client-default", "ssh_server": "openssh-server"},
		"apt":    {"wireguard": "wireguard-tools", "ssh_client": "openssh-client", "ssh_server": "openssh-server"},
		"dnf":    {"wireguard": "wireguard-tools", "ssh_client": "openssh-clients", "ssh_server": "openssh-server"},
		"yum":    {"wireguard": "wireguard-tools", "ssh_client": "openssh-clients", "ssh_server": "openssh-server"},
		"pacman": {"wireguard": "wireguard-tools", "ssh_client": "openssh", "ssh_server": "openssh"},
		"zypper": {"wireguard": "wireguard-tools", "ssh_client": "openssh", "ssh_server": "openssh"},
	}
	pkg := packages[packageManager][kind]
	if pkg == "" {
		return "", nil, nil, fmt.Errorf("cannot automatically install %s tunnel dependency with package manager %q", kind, packageManager)
	}
	switch packageManager {
	case "apk":
		return "apk", []string{"add", "--no-cache", pkg}, nil, nil
	case "apt":
		return "apt-get", []string{"install", "-y", "--no-install-recommends", pkg}, []string{"DEBIAN_FRONTEND=noninteractive"}, nil
	case "dnf", "yum":
		return packageManager, []string{"install", "-y", pkg}, nil, nil
	case "pacman":
		return "pacman", []string{"-Sy", "--noconfirm", pkg}, nil, nil
	case "zypper":
		return "zypper", []string{"--non-interactive", "install", pkg}, nil, nil
	default:
		return "", nil, nil, fmt.Errorf("unsupported package manager %q", packageManager)
	}
}

func sshServerBinary() string {
	if path, err := exec.LookPath("sshd"); err == nil {
		return path
	}
	for _, path := range []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

// managedSSHExecPath returns an absolute path named oboard-sshd that executes
// the host's real sshd binary. The Linux kernel derives the process comm from
// the basename of the path passed to execve, so running sshd through this
// symlink makes comm, argv[0], and the sshd proctitle identify every managed
// tunnel sshd process as OBoard-owned, while the link keeps resolving to the
// host binary so distribution updates still take effect. The symlink lives in
// the private tunnels state directory and is refreshed to follow host sshd
// relocation. sshd requires an absolute path for its re-exec, which this
// always provides.
func managedSSHExecPath(dir, processName string) (string, error) {
	sshd := sshServerBinary()
	if sshd == "" {
		return "", errors.New("sshd is unavailable")
	}
	if !filepath.IsAbs(sshd) {
		if absolute, err := filepath.Abs(sshd); err != nil {
			return "", fmt.Errorf("resolve %s path: %w", processName, err)
		} else {
			sshd = absolute
		}
	}
	if linkPath, err := managedSSHSymlinkTo(dir, processName, sshd); err != nil {
		return "", fmt.Errorf("create %s symlink: %w", processName, err)
	} else if linkPath != "" {
		return linkPath, nil
	}
	return "", fmt.Errorf("create %s symlink: %w", processName, errSymlinkUnavailable)
}

var errSymlinkUnavailable = errors.New("symlink unavailable")

// managedSSHSessionBinary discovers the per-connection re-exec helper of the
// host sshd (OpenSSH 9.8+ splits sshd-session out of the listener; 10.0
// further splits sshd-auth). When present, the managed config points these
// directives at same-named OBoard symlinks so the per-connection processes
// are also identifiable as OBoard-owned; the symlinks resolve to the host
// binaries. Older sshd without the directive simply keeps the single
// oboard-sshd identity for every process, because its re-exec reuses argv[0].
func managedSSHSessionBinary(dir, directive, linkName string) string {
	sshd := sshServerBinary()
	if sshd == "" {
		return ""
	}
	// #nosec G204 -- sshd is resolved from a fixed executable name or fixed absolute paths; no shell is involved.
	out, err := commandOutput(10*time.Second, sshd, "-T", "-C", "user=root,host=localhost,addr=127.0.0.1")
	if err != nil {
		return ""
	}
	var path string
	for _, line := range strings.Split(out, "\n") {
		if name, value, found := strings.Cut(line, " "); found && strings.EqualFold(strings.TrimSpace(name), directive) {
			path = strings.TrimSpace(value)
			break
		}
	}
	if path == "" || !filepath.IsAbs(path) {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return ""
	}
	if linkPath, err := managedSSHSymlinkTo(dir, linkName, path); err == nil {
		return linkPath
	}
	return ""
}

// managedSSHSymlinkTo (re)points dir/linkName at target and returns the link
// path, or "" when the link cannot be created. A stale link or unexpected
// regular file is replaced; a link already pointing at target is kept.
func managedSSHSymlinkTo(dir, linkName, target string) (string, error) {
	linkPath := filepath.Join(dir, linkName)
	if existing, err := os.Readlink(linkPath); err == nil {
		if existing == target {
			return linkPath, nil
		}
		if err := os.Remove(linkPath); err != nil {
			return "", err
		}
	} else if _, statErr := os.Stat(linkPath); statErr == nil {
		// A regular file here can only be tampering or a partially failed
		// removal; never execute it.
		if err := os.Remove(linkPath); err != nil {
			return "", err
		}
	}
	if err := os.Symlink(target, linkPath); err != nil {
		return "", err
	}
	return linkPath, nil
}

func (r *Runner) applyTunnelSet(tunnels []model.Tunnel, result *tunnelApplyResult) error {
	if err := validateTunnelSet(tunnels, result.Capabilities); err != nil {
		return err
	}
	dir := r.stateDirPath(tunnelsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := r.stopManagedTunnels(dir, result); err != nil {
		return err
	}
	if err := validateManagedSSHServerPortsAvailable(tunnels); err != nil {
		return err
	}
	if err := r.reconcileSSHServerAccount(dir, tunnels); err != nil {
		return err
	}
	for _, t := range tunnels {
		switch t.Type {
		case model.TunnelTypeWireGuard:
			mtu, err := r.applyWireGuardTunnel(dir, t)
			if err != nil {
				return err
			}
			result.WireGuard++
			if result.MTUs != nil {
				result.MTUs[r.wireGuardInterfaceName(t.ID)] = mtu
			}
		case model.TunnelTypeSSH:
			cfg := parseSSHTunnelConfig(t.ConfigJSON)
			if !cfg.ManagedPair || cfg.Role != "server" {
				if err := r.applySSHTunnel(dir, t); err != nil {
					return err
				}
			}
			result.SSH++
		default:
			return fmt.Errorf("unsupported tunnel type %q", t.Type)
		}
		result.Applied++
		result.Tunnels[fmt.Sprint(t.ID)] = string(t.Type)
	}
	return nil
}

func validateTunnelSet(tunnels []model.Tunnel, capabilities map[string]bool) error {
	for _, tunnel := range tunnels {
		if err := core.ValidateTunnelConfig(tunnel); err != nil {
			return err
		}
		if strings.TrimSpace(tunnel.TargetEndpoint) != "" {
			if err := core.ValidateTunnelEndpoint(tunnel.TargetEndpoint); err != nil {
				return err
			}
		}
		switch tunnel.Type {
		case model.TunnelTypeWireGuard:
			if !capabilities["wireguard"] {
				return fmt.Errorf("tunnel %q requires wg and wg-quick on Linux", tunnel.Name)
			}
		case model.TunnelTypeSSH:
			cfg := parseSSHTunnelConfig(tunnel.ConfigJSON)
			if cfg.ManagedPair && cfg.Role == "server" {
				if !capabilities["ssh_server"] {
					return fmt.Errorf("tunnel %q requires sshd", tunnel.Name)
				}
			} else {
				if !capabilities["ssh"] {
					return fmt.Errorf("tunnel %q requires ssh binary", tunnel.Name)
				}
				if strings.TrimSpace(tunnel.TargetEndpoint) == "" {
					return fmt.Errorf("ssh tunnel %q requires target_endpoint", tunnel.Name)
				}
			}
		default:
			return fmt.Errorf("unsupported tunnel type %q", tunnel.Type)
		}
	}
	return nil
}

func (r *Runner) stopManagedTunnels(dir string, result *tunnelApplyResult) error {
	if pids, err := filepath.Glob(filepath.Join(dir, "ssh-*.pid")); err == nil {
		for _, pidPath := range pids {
			if err := stopManagedProcess(pidPath); err != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("stop ssh tunnel %s: %v", filepath.Base(pidPath), err))
			}
		}
	}
	if pids, err := filepath.Glob(filepath.Join(dir, "sshd-*.pid")); err == nil {
		for _, pidPath := range pids {
			if err := stopManagedProcess(pidPath); err != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("stop managed sshd %s: %v", filepath.Base(pidPath), err))
			}
		}
	}
	if keys, err := filepath.Glob(filepath.Join(dir, "ssh-*.key")); err == nil {
		for _, keyPath := range keys {
			if err := os.Remove(keyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				result.Warnings = append(result.Warnings, fmt.Sprintf("remove managed SSH key %s: %v", filepath.Base(keyPath), err))
			}
		}
	}
	wgPattern := "obw*.conf"
	if r.stealthOn() {
		prefix := r.Config().Stealth.Identity.SshName
		if len(prefix) > 6 {
			prefix = prefix[:6]
		}
		wgPattern = prefix + "*.conf"
	}
	if configs, err := filepath.Glob(r.tunnelArtifactPath(dir, wgPattern)); err == nil && len(configs) > 0 {
		_, wgQuickErr := exec.LookPath("wg-quick")
		for _, path := range configs {
			if wgQuickErr == nil {
				if err := runCommand(r.commandTimeout(), "wg-quick", "down", path); err != nil {
					result.Warnings = append(result.Warnings, fmt.Sprintf("down wireguard %s: %v", filepath.Base(path), err))
				}
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				result.Warnings = append(result.Warnings, fmt.Sprintf("remove wireguard config %s: %v", filepath.Base(path), err))
			}
		}
	}
	// In stealth mode the plaintext runtime artifacts live in a tmpfs
	// directory; remove them so nothing outlives the apply.
	if runtimeDir, ok := r.tunnelRuntimeDir(); ok {
		if entries, err := os.ReadDir(runtimeDir); err == nil {
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				name := entry.Name()
				if strings.HasPrefix(name, "ssh-") || strings.HasPrefix(name, "sshd-") {
					_ = os.Remove(filepath.Join(runtimeDir, name))
				}
			}
		}
	}
	return nil
}

func renderWireGuardTunnelConfig(t model.Tunnel) (string, int, error) {
	var cfg struct {
		PrivateKey          string   `json:"private_key"`
		PeerPublicKey       string   `json:"peer_public_key"`
		AllowedIPs          []string `json:"allowed_ips"`
		PersistentKeepalive int      `json:"persistent_keepalive"`
		MTU                 int      `json:"mtu"`
	}
	_ = json.Unmarshal([]byte(t.ConfigJSON), &cfg)
	if cfg.PrivateKey == "" || cfg.PeerPublicKey == "" {
		return "", 0, fmt.Errorf("wireguard tunnel %q requires config_json.private_key and peer_public_key", t.Name)
	}
	if len(cfg.AllowedIPs) == 0 && strings.TrimSpace(t.PeerAddress) != "" {
		cfg.AllowedIPs = []string{t.PeerAddress}
	}
	if cfg.PersistentKeepalive == 0 {
		cfg.PersistentKeepalive = 25
	}
	mtu := core.EffectiveWireGuardTunnelMTU(cfg.MTU)
	var b strings.Builder
	b.WriteString("# Generated. Do not edit manually.\n")
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + cfg.PrivateKey + "\n")
	if t.LocalAddress != "" {
		b.WriteString("Address = " + t.LocalAddress + "\n")
	}
	if t.ListenPort > 0 {
		b.WriteString(fmt.Sprintf("ListenPort = %d\n", t.ListenPort))
	}
	// Always set an explicit persistent MTU so wg-quick never falls back to
	// deriving (NIC MTU - 80) from a local Jumbo-frame interface.
	b.WriteString(fmt.Sprintf("MTU = %d\n", mtu))
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + cfg.PeerPublicKey + "\n")
	if t.TargetEndpoint != "" && t.TargetPort > 0 {
		b.WriteString("Endpoint = " + net.JoinHostPort(t.TargetEndpoint, fmt.Sprint(t.TargetPort)) + "\n")
	}
	if len(cfg.AllowedIPs) > 0 {
		b.WriteString("AllowedIPs = " + strings.Join(cfg.AllowedIPs, ",") + "\n")
	}
	b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", cfg.PersistentKeepalive))
	return b.String(), mtu, nil
}

func (r *Runner) applyWireGuardTunnel(dir string, t model.Tunnel) (int, error) {
	rendered, mtu, err := renderWireGuardTunnelConfig(t)
	if err != nil {
		return 0, err
	}
	name := r.wireGuardInterfaceName(t.ID)
	path, err := r.writeTunnelArtifact(dir, name+".conf", []byte(rendered), 0o600)
	if err != nil {
		return 0, err
	}
	_ = runCommand(r.commandTimeout(), "wg-quick", "down", path)
	if err := runCommand(r.commandTimeout(), "wg-quick", "up", path); err != nil {
		return 0, err
	}
	return mtu, nil
}

func (r *Runner) wireGuardTunnelsCurrent(tunnels []model.Tunnel) bool {
	dir := r.stateDirPath(tunnelsDir)
	for _, t := range tunnels {
		if t.Type != model.TunnelTypeWireGuard {
			continue
		}
		rendered, expectedMTU, err := renderWireGuardTunnelConfig(t)
		if err != nil {
			return false
		}
		name := r.wireGuardInterfaceName(t.ID)
		confPath := r.tunnelArtifactPath(dir, name+".conf")
		// #nosec G304 -- confPath is a fixed file below the Agent's private tunnel directory.
		existing, err := os.ReadFile(confPath)
		if err != nil || string(existing) != rendered {
			return false
		}
		if _, err := r.checkWireGuardInterface(name, expectedMTU); err != nil {
			return false
		}
	}
	return true
}

func (r *Runner) checkWireGuardInterface(interfaceName string, expectedMTU int) (int, error) {
	if r.wireGuardInterfaceCheck != nil {
		return r.wireGuardInterfaceCheck(interfaceName, expectedMTU)
	}
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return 0, fmt.Errorf("wireguard 接口 %s 不存在：%w", interfaceName, err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return iface.MTU, fmt.Errorf("wireguard 接口 %s 未处于 UP 状态", interfaceName)
	}
	if expectedMTU > 0 && iface.MTU != expectedMTU {
		return iface.MTU, fmt.Errorf("wireguard 接口 %s 实际 MTU 为 %d，与配置值 %d 不一致", interfaceName, iface.MTU, expectedMTU)
	}
	return iface.MTU, nil
}

func (r *Runner) checkWireGuardRoute(interfaceName string, peerIP netip.Addr) (string, error) {
	if r.wireGuardRouteCheck != nil {
		return r.wireGuardRouteCheck(interfaceName, peerIP)
	}
	out, err := commandOutput(5*time.Second, "ip", "route", "get", peerIP.String())
	if err != nil {
		return "", fmt.Errorf("查询到 %s 的路由失败：%w", peerIP.String(), err)
	}
	dev := firstRegexpString(`\bdev\s+(\S+)`, out)
	if dev != interfaceName {
		return dev, fmt.Errorf("到对端隧道地址 %s 的路由经由 %s 而非 WireGuard 接口 %s", peerIP.String(), firstNonEmpty(dev, "未知接口"), interfaceName)
	}
	return dev, nil
}

func (r *Runner) verifyTunnelsReady(plan model.TunnelPlan, freshApply bool) (tunnelVerifyResult, error) {
	res := tunnelVerifyResult{Version: plan.Version, Entries: make([]tunnelVerifyEntry, 0, len(plan.Tunnels))}
	targetsByTunnel := make(map[int64][]model.TunnelVerifyTarget)
	for _, target := range plan.VerifyTargets {
		targetsByTunnel[target.TunnelID] = append(targetsByTunnel[target.TunnelID], target)
	}
	handshakeTimeout := wireGuardHandshakeTimeout
	serviceTimeout := wireGuardPeerServiceWindow
	if r.tunnelVerifyTimeout > 0 {
		handshakeTimeout = r.tunnelVerifyTimeout
		serviceTimeout = r.tunnelVerifyTimeout
	}
	for _, t := range plan.Tunnels {
		switch t.Type {
		case model.TunnelTypeWireGuard:
			_, expectedMTU, err := renderWireGuardTunnelConfig(t)
			if err != nil {
				return res, err
			}
			ifaceName := r.wireGuardInterfaceName(t.ID)
			actualMTU, err := r.checkWireGuardInterface(ifaceName, expectedMTU)
			if err != nil {
				return res, err
			}
			peerIP, err := wireGuardPeerIP(t.PeerAddress)
			if err != nil {
				return res, err
			}
			routeDev, err := r.checkWireGuardRoute(ifaceName, peerIP)
			if err != nil {
				return res, err
			}
			entry := tunnelVerifyEntry{
				TunnelID:  t.ID,
				Type:      string(t.Type),
				Interface: ifaceName,
				MTU:       actualMTU,
				RouteDev:  routeDev,
			}
			activeSender := strings.TrimSpace(t.TargetEndpoint) != "" && t.TargetPort > 0
			if activeSender {
				if err := r.waitWireGuardHandshake(ifaceName, t.PeerAddress, handshakeTimeout, freshApply); err != nil {
					return res, err
				}
				entry.Handshake = "verified"
				for _, target := range targetsByTunnel[t.ID] {
					addr, addrErr := netip.ParseAddr(strings.TrimSpace(target.Address))
					if addrErr != nil || addr != peerIP {
						return res, fmt.Errorf("wireguard 隧道 %s 校验目标地址 %q 与对端地址 %s 不匹配", ifaceName, target.Address, peerIP.String())
					}
					if target.Port <= 0 || target.Port > 65535 {
						return res, fmt.Errorf("wireguard 隧道 %s 校验目标端口 %d 无效", ifaceName, target.Port)
					}
					network := strings.ToLower(strings.TrimSpace(target.Network))
					if network == "" {
						network = "tcp"
					}
					if network == "udp" {
						entry.SkippedChecks = append(entry.SkippedChecks, fmt.Sprintf("%s:%d/udp", addr.String(), target.Port))
						continue
					}
					if network != "tcp" {
						return res, fmt.Errorf("wireguard 隧道 %s 校验目标网络类型 %q 不受支持", ifaceName, network)
					}
					endpoint := net.JoinHostPort(addr.String(), strconv.Itoa(target.Port))
					if err := r.waitForTunnelPeerService(endpoint, serviceTimeout); err != nil {
						return res, fmt.Errorf("wireguard 隧道 %s 对端服务端口 %s 不可达：%w", ifaceName, endpoint, err)
					}
					entry.PeerServices = append(entry.PeerServices, endpoint)
				}
			} else {
				entry.Handshake = "passive_receiver_ready"
			}
			res.Entries = append(res.Entries, entry)
			res.Checked++
		case model.TunnelTypeSSH:
			cfg := parseSSHTunnelConfig(t.ConfigJSON)
			entry := tunnelVerifyEntry{TunnelID: t.ID, Type: string(t.Type)}
			if cfg.ManagedPair && cfg.Role == "server" {
				endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.ServerPort))
				if err := r.waitForTunnelPeerService(endpoint, 3*time.Second); err != nil {
					return res, fmt.Errorf("managed sshd 服务端口 %s 不可达：%w", endpoint, err)
				}
				entry.PeerServices = append(entry.PeerServices, endpoint)
			} else if addr, ok := sshLocalForwardAddress(cfg.LocalForward); ok {
				if err := r.waitForTunnelPeerService(addr, 5*time.Second); err != nil {
					return res, fmt.Errorf("ssh 隧道 %q 本地转发端口 %s 不可达：%w", t.Name, addr, err)
				}
				entry.PeerServices = append(entry.PeerServices, addr)
			}
			res.Entries = append(res.Entries, entry)
			res.Checked++
		}
	}
	return res, nil
}

func (r *Runner) waitWireGuardHandshake(interfaceName, peerAddress string, timeout time.Duration, freshOnly bool) error {
	if r.wireGuardHandshakeWait != nil {
		return r.wireGuardHandshakeWait(interfaceName, peerAddress, timeout, freshOnly)
	}
	if freshOnly {
		return waitForWireGuardHandshake(interfaceName, peerAddress, timeout)
	}
	return waitForRecentWireGuardHandshake(interfaceName, peerAddress, timeout, wireGuardHandshakeMaxAge)
}

func (r *Runner) waitForTunnelPeerService(address string, timeout time.Duration) error {
	dial := r.tunnelVerifyPortDial
	if dial == nil {
		dial = func(network, addr string, d time.Duration) error {
			conn, err := net.DialTimeout(network, addr, d)
			if err != nil {
				return err
			}
			return conn.Close()
		}
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		perAttempt := 2 * time.Second
		if remaining := time.Until(deadline); remaining > 0 && remaining < perAttempt {
			perAttempt = remaining
		}
		if err := dial("tcp", address, perAttempt); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			if lastErr == nil {
				lastErr = errors.New("connection timed out")
			}
			return lastErr
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// wireGuardInterfaceName derives the WireGuard interface (and config) name
// for a tunnel. Standard mode keeps the historical obw<id>; stealth mode uses
// a prefix from the generated identity so `ip link` shows no OBoard marker.
// Linux interface names are limited to 15 characters, so the prefix is short
// and very large IDs fall back to a hash suffix.
func (r *Runner) wireGuardInterfaceName(id int64) string {
	if !r.stealthOn() {
		return fmt.Sprintf("obw%d", id)
	}
	prefix := r.Config().Stealth.Identity.SshName
	if len(prefix) > 6 {
		prefix = prefix[:6]
	}
	name := fmt.Sprintf("%s%d", prefix, id)
	if len(name) > 15 {
		digest := sha256.Sum256([]byte(fmt.Sprintf("wg-%d", id)))
		name = fmt.Sprintf("%s%x", prefix, digest[:4])
	}
	return name[:min(15, len(name))]
}

func waitForWireGuardHandshake(interfaceName, peerAddress string, timeout time.Duration) error {
	return waitForRecentWireGuardHandshake(interfaceName, peerAddress, timeout, 0)
}

func waitForRecentWireGuardHandshake(interfaceName, peerAddress string, timeout, maxAge time.Duration) error {
	peerIP, err := wireGuardPeerIP(peerAddress)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		triggerWireGuardPeer(peerIP)
		output, showErr := commandOutput(2*time.Second, "wg", "show", interfaceName, "latest-handshakes")
		if showErr == nil {
			nowUnix := time.Now().Unix()
			for _, line := range strings.Split(output, "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				stamp, parseErr := strconv.ParseInt(fields[len(fields)-1], 10, 64)
				if parseErr == nil && stamp > 0 {
					if maxAge <= 0 || nowUnix-stamp <= int64(maxAge/time.Second) {
						return nil
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("wireguard interface %s did not complete a peer handshake within %s", interfaceName, timeout)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func wireGuardPeerIP(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		return prefix.Addr(), nil
	}
	if address, err := netip.ParseAddr(raw); err == nil {
		return address, nil
	}
	return netip.Addr{}, fmt.Errorf("wireguard peer address %q is invalid", raw)
}

func triggerWireGuardPeer(peer netip.Addr) {
	address := net.UDPAddr{IP: net.IP(peer.AsSlice()), Port: 9}
	conn, err := net.DialUDP("udp", nil, &address)
	if err != nil {
		return
	}
	_, _ = conn.Write([]byte{0})
	_ = conn.Close()
}

func parseSSHTunnelConfig(raw string) sshTunnelConfig {
	var cfg sshTunnelConfig
	_ = json.Unmarshal([]byte(raw), &cfg)
	return cfg
}

func (r *Runner) reconcileSSHServerAccount(dir string, tunnels []model.Tunnel) error {
	serverTunnels := make([]model.Tunnel, 0)
	for _, tunnel := range tunnels {
		if tunnel.Type != model.TunnelTypeSSH {
			continue
		}
		cfg := parseSSHTunnelConfig(tunnel.ConfigJSON)
		if cfg.ManagedPair && cfg.Role == "server" {
			serverTunnels = append(serverTunnels, tunnel)
		}
	}
	marker := filepath.Join(dir, "ssh-account-managed")
	if len(serverTunnels) == 0 {
		if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("managed SSH server account requires root on Linux")
	}
	identity := r.managedSSHIdentity()
	account, err := r.ensureManagedSSHAccount(marker, identity)
	if err != nil {
		return err
	}
	sshDir := filepath.Join(identity.Home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return err
	}
	if err := os.Chown(identity.Home, uid, gid); err != nil {
		return err
	}
	// #nosec G302 -- this is a directory and 0700 is the intended private-directory mode.
	if err := os.Chmod(identity.Home, 0o700); err != nil {
		return err
	}
	if err := os.Chown(sshDir, uid, gid); err != nil {
		return err
	}
	sort.Slice(serverTunnels, func(i, j int) bool { return serverTunnels[i].ID < serverTunnels[j].ID })
	lines := make([]string, 0, len(serverTunnels))
	for _, tunnel := range serverTunnels {
		cfg := parseSSHTunnelConfig(tunnel.ConfigJSON)
		publicKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cfg.AuthorizedKey))
		if err != nil {
			return fmt.Errorf("ssh tunnel %q authorized key: %w", tunnel.Name, err)
		}
		canonicalKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey)))
		keyComment := fmt.Sprintf("oboard-tunnel-%d", tunnel.ID)
		if r.stealthOn() {
			keyComment = fmt.Sprintf("tunnel-%d", tunnel.ID)
		}
		lines = append(lines, fmt.Sprintf("command=\"/bin/false\",no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc,permitopen=\"%s\" %s %s", cfg.PermitOpen, canonicalKey, keyComment))
	}
	authorizedKeys := filepath.Join(sshDir, "authorized_keys")
	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	if err := atomicWriteFile(authorizedKeys, []byte(content), 0o600); err != nil {
		return err
	}
	if err := os.Chown(authorizedKeys, uid, gid); err != nil {
		return err
	}
	ports := map[int]bool{}
	for _, tunnel := range serverTunnels {
		ports[parseSSHTunnelConfig(tunnel.ConfigJSON).ServerPort] = true
	}
	for port := range ports {
		if err := r.startManagedSSHServer(dir, port); err != nil {
			return err
		}
	}
	return nil
}

func validateManagedSSHServerPortsAvailable(tunnels []model.Tunnel) error {
	ports := map[int]bool{}
	for _, tunnel := range tunnels {
		if tunnel.Type != model.TunnelTypeSSH {
			continue
		}
		cfg := parseSSHTunnelConfig(tunnel.ConfigJSON)
		if cfg.ManagedPair && cfg.Role == "server" {
			ports[cfg.ServerPort] = true
		}
	}
	for port := range ports {
		if err := managedSSHServerPortAvailable(port); err != nil {
			return err
		}
	}
	return nil
}

func managedSSHServerPortAvailable(port int) error {
	if port <= 0 || port > 65535 {
		return errors.New("managed SSH server port is invalid")
	}
	addresses, err := managedSSHListenAddresses()
	if err != nil {
		return err
	}
	for _, address := range addresses {
		listener, err := net.Listen(address.network, net.JoinHostPort(address.host, strconv.Itoa(port)))
		if err != nil {
			return fmt.Errorf("目标端隧道服务端口 %d 已被其他进程占用", port)
		}
		if err := listener.Close(); err != nil {
			return err
		}
	}
	return nil
}

type managedSSHListenAddress struct {
	network string
	host    string
}

func managedSSHListenAddresses() ([]managedSSHListenAddress, error) {
	addresses := []managedSSHListenAddress{{network: "tcp4", host: "127.0.0.1"}, {network: "tcp4", host: "0.0.0.0"}}
	seen := map[string]bool{"tcp4|127.0.0.1": true, "tcp4|0.0.0.0": true}
	ipv6 := tcp6Available()
	if ipv6 {
		addresses = append(addresses, managedSSHListenAddress{network: "tcp6", host: "::1"}, managedSSHListenAddress{network: "tcp6", host: "::"})
		seen["tcp6|::1"] = true
		seen["tcp6|::"] = true
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list local interfaces for managed SSH port check: %w", err)
	}
	for _, iface := range interfaces {
		interfaceAddresses, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("list addresses for interface %s: %w", iface.Name, err)
		}
		for _, raw := range interfaceAddresses {
			var ip net.IP
			switch address := raw.(type) {
			case *net.IPNet:
				ip = address.IP
			case *net.IPAddr:
				ip = address.IP
			}
			if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
				continue
			}
			network, host := "tcp6", ip.String()
			if ipv4 := ip.To4(); ipv4 != nil {
				network, host = "tcp4", ipv4.String()
			} else if !ipv6 {
				continue
			} else if ip.IsLinkLocalUnicast() {
				host += "%" + iface.Name
			}
			key := network + "|" + host
			if !seen[key] {
				seen[key] = true
				addresses = append(addresses, managedSSHListenAddress{network: network, host: host})
			}
		}
	}
	return addresses, nil
}

func tcp6Available() bool {
	listener, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

func (r *Runner) ensureManagedSSHAccount(marker string, identity managedSSHIdentity) (*user.User, error) {
	account, lookupErr := user.Lookup(identity.User)
	markerExists := false
	if _, err := os.Stat(marker); err == nil {
		markerExists = true
	}
	if lookupErr == nil {
		if !markerExists {
			return nil, fmt.Errorf("refusing to modify existing unmanaged account %q", identity.User)
		}
		if err := setManagedSSHPasswordHash(identity.User); err != nil {
			return nil, err
		}
		return account, nil
	}
	if _, ok := lookupErr.(user.UnknownUserError); !ok {
		return nil, lookupErr
	}
	if err := os.MkdirAll(identity.Home, 0o700); err != nil {
		return nil, err
	}
	nologin := "/usr/sbin/nologin"
	if _, err := os.Stat(nologin); err != nil {
		nologin = "/sbin/nologin"
		if _, err := os.Stat(nologin); err != nil {
			nologin = "/bin/false"
		}
	}
	if _, err := exec.LookPath("useradd"); err == nil {
		if err := runCommand(20*time.Second, "useradd", "--system", "--user-group", "--home-dir", identity.Home, "--shell", nologin, identity.User); err != nil {
			return nil, err
		}
	} else if _, err := exec.LookPath("adduser"); err == nil {
		if err := runCommand(20*time.Second, "adduser", "-S", "-D", "-H", "-h", identity.Home, "-s", nologin, identity.User); err != nil {
			return nil, err
		}
	} else {
		return nil, errors.New("managed SSH account requires useradd or adduser")
	}
	if err := atomicWriteFile(marker, []byte(identity.User+"\n"), 0o600); err != nil {
		return nil, err
	}
	if err := setManagedSSHPasswordHash(identity.User); err != nil {
		return nil, err
	}
	account, err := user.Lookup(identity.User)
	if err != nil {
		return nil, err
	}
	return account, nil
}

func setManagedSSHPasswordHash(userName string) error {
	// OpenSSH rejects accounts whose shadow hash begins with ! or *. A literal
	// invalid hash keeps the account enabled for public-key forwarding while no
	// password can ever verify against it.
	if path, err := exec.LookPath("chpasswd"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// #nosec G204 -- path is returned by exec.LookPath for the fixed chpasswd executable.
		cmd := exec.CommandContext(ctx, path, "-e")
		cmd.Stdin = strings.NewReader(userName + ":x\n")
		var out limitBuffer
		out.limit = commandOutputLimit
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("enable managed SSH account: %w: %s", err, out.String())
		}
		return nil
	}
	if _, err := exec.LookPath("usermod"); err == nil {
		return runCommand(10*time.Second, "usermod", "-p", "x", userName)
	}
	return errors.New("managed SSH account requires chpasswd or usermod")
}

func (r *Runner) startManagedSSHServer(dir string, port int) error {
	if port <= 0 {
		return errors.New("managed SSH server port is invalid")
	}
	identity := r.managedSSHIdentity()
	sshd, err := managedSSHExecPath(dir, identity.ProcessName)
	if err != nil {
		return err
	}
	// The host key is persistent server identity: it is stored encrypted at
	// rest (standard mode keeps the plaintext PEM) and materialized for the
	// sshd process. ssh-keygen writes the key itself, so generation goes
	// through the runtime artifact path and is then persisted.
	hostKeyArtifact := fmt.Sprintf("sshd-%d.hostkey", port)
	hostKeyPath := filepath.Join(dir, "sshd-host-ed25519")
	hostKeyBytes, readErr := r.stateReadPath(hostKeyPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if len(hostKeyBytes) == 0 {
		if _, keygenErr := exec.LookPath("ssh-keygen"); keygenErr != nil {
			return errors.New("managed sshd requires ssh-keygen")
		}
		if err := runCommand(20*time.Second, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKeyPath); err != nil {
			return err
		}
		if hostKeyBytes, readErr = r.stateReadPath(hostKeyPath); readErr != nil {
			return readErr
		}
	}
	if r.stealthOn() {
		// Re-encrypt the generated key at rest and keep only a tmpfs copy for
		// the daemon. The plaintext generated by ssh-keygen is overwritten by
		// the encrypted envelope immediately.
		if err := r.stateWritePath(hostKeyPath, hostKeyBytes, 0o600); err != nil {
			return err
		}
		materialized, err := r.writeTunnelArtifact(dir, hostKeyArtifact, hostKeyBytes, 0o600)
		if err != nil {
			return err
		}
		hostKeyPath = materialized
	}
	pidPath := filepath.Join(dir, fmt.Sprintf("sshd-%d.pid", port))
	logPath := filepath.Join(dir, fmt.Sprintf("sshd-%d.log", port))
	config, err := r.managedSSHServerConfig(dir, port, hostKeyPath)
	if err != nil {
		return err
	}
	configPath, err := r.writeTunnelArtifact(dir, fmt.Sprintf("sshd-%d.conf", port), []byte(config), 0o600)
	if err != nil {
		return err
	}
	// #nosec G301 -- OpenSSH requires /run/sshd to be searchable by the daemon before privilege separation.
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
		return err
	}
	if err := runCommand(10*time.Second, sshd, "-t", "-f", configPath); err != nil {
		return fmt.Errorf("validate managed sshd config: %w", err)
	}
	if err := stopManagedProcess(pidPath); err != nil {
		return err
	}
	// #nosec G304 -- logPath is a fixed file name below the private tunnel state directory.
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	// #nosec G204 -- sshd is the oboard-sshd symlink resolving to the host's fixed sshd binary; no shell is involved.
	cmd := exec.Command(sshd, "-D", "-e", "-f", configPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	_ = logFile.Close()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	select {
	case err := <-waitCh:
		return fmt.Errorf("managed sshd exited before ready: %w%s", err, sshFailureLogSuffix(logPath))
	case <-time.After(300 * time.Millisecond):
	}
	if err := writeManagedPIDFile(pidPath, cmd.Process.Pid, identity.ProcessName); err != nil {
		_ = cmd.Process.Kill()
		<-waitCh
		return err
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = stopManagedProcess(pidPath)
	return fmt.Errorf("managed sshd is not listening on %s%s", address, sshFailureLogSuffix(logPath))
}

// managedSSHServerConfig renders the sshd_config for the managed tunnel
// server. The listener itself is always started through the oboard-sshd
// symlink (see managedSSHExecPath). OpenSSH 9.8+ execs a fixed sshd-session
// binary for every connection and 10.0+ further execs sshd-auth for
// authentication; when the host sshd reports those directives through
// `sshd -T`, they are pointed at OBoard-named symlinks so the per-connection
// processes are identifiable too. Older sshd re-execs argv[0] (the
// oboard-sshd symlink) and needs no directive. An unknown directive would
// fail `sshd -t`, so each is emitted only when the host sshd itself reports
// it.
func (r *Runner) managedSSHServerConfig(dir string, port int, hostKeyPath string) (string, error) {
	identity := r.managedSSHIdentity()
	if _, err := managedSSHExecPath(dir, identity.ProcessName); err != nil {
		return "", err
	}
	configLines := []string{
		"Port " + strconv.Itoa(port),
		"AddressFamily any",
		"HostKey " + hostKeyPath,
		"PidFile " + identity.PidPrefix + "-" + strconv.Itoa(port) + ".pid",
		"AuthorizedKeysFile " + filepath.Join(identity.Home, ".ssh", "authorized_keys"),
		"AuthenticationMethods publickey",
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitRootLogin no",
		"AllowUsers " + identity.User,
		"AllowTcpForwarding local",
		"AllowAgentForwarding no",
		"GatewayPorts no",
		"X11Forwarding no",
		"PermitTTY no",
		"PermitUserRC no",
		"ForceCommand /bin/false",
		"UsePAM no",
		"StrictModes yes",
		"LogLevel ERROR",
	}
	if sessionPath := managedSSHSessionBinary(dir, "sshdsessionpath", identity.ProcessName+"-session"); sessionPath != "" {
		configLines = append(configLines, "SshdSessionPath "+sessionPath)
	}
	if authPath := managedSSHSessionBinary(dir, "sshdauthpath", identity.ProcessName+"-auth"); authPath != "" {
		configLines = append(configLines, "SshdAuthPath "+authPath)
	}
	return strings.Join(append(configLines, ""), "\n"), nil
}

func (r *Runner) applySSHTunnel(dir string, t model.Tunnel) error {
	// Re-validate at apply time so a compromised controller cannot smuggle
	// ProxyCommand-style extra_args past an older validation path.
	if err := core.ValidateTunnelConfig(t); err != nil {
		return err
	}
	if err := core.ValidateTunnelEndpoint(t.TargetEndpoint); err != nil {
		return fmt.Errorf("ssh tunnel %q target_endpoint: %w", t.Name, err)
	}
	cfg := parseSSHTunnelConfig(t.ConfigJSON)
	if cfg.User == "" {
		return fmt.Errorf("ssh tunnel %q requires config_json.user", t.Name)
	}
	if t.TargetEndpoint == "" {
		return fmt.Errorf("ssh tunnel %q requires target_endpoint or a target server address", t.Name)
	}
	pidPath := filepath.Join(dir, fmt.Sprintf("ssh-%d.pid", t.ID))
	if err := stopManagedProcess(pidPath); err != nil {
		return err
	}
	keyPath := cfg.KeyPath
	if cfg.ManagedPair {
		if cfg.Role != "client" {
			return fmt.Errorf("ssh tunnel %q cannot start non-client managed role %q", t.Name, cfg.Role)
		}
		var err error
		keyPath, err = r.writeTunnelArtifact(dir, fmt.Sprintf("ssh-%d.key", t.ID), []byte(cfg.ClientPrivateKey), 0o600)
		if err != nil {
			return err
		}
	}
	if keyPath == "" {
		return fmt.Errorf("ssh tunnel %q requires an explicit private key", t.Name)
	}
	args := []string{
		"-N",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3",
		"-o", "ConnectTimeout=5",
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "PreferredAuthentications=publickey",
		"-i", keyPath,
	}
	if cfg.ManagedPair {
		knownHostsPath := r.tunnelArtifactPath(dir, "ssh-known-hosts")
		// #nosec G304 -- knownHostsPath is a fixed runtime artifact path below the private tunnel state or runtime directory.
		knownHostsFile, err := os.OpenFile(knownHostsPath, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_ = knownHostsFile.Close()
		args = append(args, "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile="+knownHostsPath)
	}
	if cfg.LocalForward != "" {
		args = append(args, "-L", cfg.LocalForward)
	}
	if cfg.RemoteForward != "" {
		args = append(args, "-R", cfg.RemoteForward)
	}
	// Intentionally no ExtraArgs: OpenSSH option injection is rejected by ValidateTunnelConfig.
	endpoint := t.TargetEndpoint
	if t.TargetPort > 0 {
		args = append(args, "-p", fmt.Sprint(t.TargetPort))
	}
	args = append(args, cfg.User+"@"+endpoint)
	logPath := filepath.Join(dir, fmt.Sprintf("ssh-%d.log", t.ID))
	_ = os.Remove(logPath)
	deadline := time.Now()
	if cfg.ManagedPair {
		deadline = deadline.Add(managedSSHReadyTimeout)
	}
	var lastErr error
	for {
		// #nosec G204 -- the executable is the fixed OpenSSH client (through the managed symlink in stealth mode) and validated fields are separate argv entries.
		cmd := exec.Command(r.sshClientBinary(dir), args...)
		// #nosec G304 -- logPath is a fixed file below the private tunnel state directory.
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			_ = logFile.Close()
			lastErr = err
		} else {
			_ = logFile.Close()
			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()
			if address, ok := sshLocalForwardAddress(cfg.LocalForward); cfg.ManagedPair && ok {
				ready, waitErr := waitForSSHLocalForward(cmd, waitCh, address, 7*time.Second)
				if ready {
					// The wait goroutine reaps the managed process after a later desired-state update.
					return recordManagedChild(cmd, waitCh, pidPath, filepath.Base(cmd.Path))
				}
				lastErr = waitErr
			} else {
				select {
				case err := <-waitCh:
					if err == nil {
						lastErr = errors.New("process exited before forwarding became ready")
					} else {
						lastErr = err
					}
				case <-time.After(500 * time.Millisecond):
					if err, exited := sshTunnelWaitExit(cmd, waitCh); exited {
						lastErr = err
						break
					}
					return recordManagedChild(cmd, waitCh, pidPath, filepath.Base(cmd.Path))
				}
			}
		}
		if !cfg.ManagedPair || time.Now().After(deadline) {
			return fmt.Errorf("ssh tunnel %q failed before forwarding became ready: %w%s", t.Name, lastErr, sshFailureLogSuffix(logPath))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// sshClientBinary returns the ssh client executable. In stealth mode a
// same-named symlink in the tunnels directory renames the process so `ps`
// shows the generated identity instead of a plain ssh client started by an
// unknown service.
func (r *Runner) sshClientBinary(dir string) string {
	identity := r.managedSSHIdentity()
	if !r.stealthOn() {
		return "ssh"
	}
	if sshBinary, err := exec.LookPath("ssh"); err == nil {
		if linkPath, err := managedSSHSymlinkTo(dir, identity.SSHName, sshBinary); err == nil && linkPath != "" {
			return linkPath
		}
	}
	return "ssh"
}

func sshTunnelProcessAlive(cmd *exec.Cmd) bool {
	if cmd == nil || cmd.Process == nil {
		return false
	}
	return processAlive(cmd.Process.Pid)
}

func sshTunnelWaitExit(cmd *exec.Cmd, waitCh <-chan error) (error, bool) {
	select {
	case err := <-waitCh:
		if err == nil {
			err = errors.New("process exited before forwarding became ready")
		}
		return err, true
	default:
	}
	if sshTunnelProcessAlive(cmd) {
		return nil, false
	}
	select {
	case err := <-waitCh:
		if err == nil {
			err = errors.New("process exited before forwarding became ready")
		}
		return err, true
	case <-time.After(200 * time.Millisecond):
		return errors.New("process exited before forwarding became ready"), true
	}
}

func waitForSSHLocalForward(cmd *exec.Cmd, waitCh <-chan error, address string, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	var lastDialErr error
	for {
		select {
		case err := <-waitCh:
			if err == nil {
				err = errors.New("process exited before forwarding became ready")
			}
			return false, err
		default:
		}
		conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true, nil
		}
		lastDialErr = err
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			select {
			case <-waitCh:
			case <-time.After(time.Second):
			}
			return false, fmt.Errorf("local forward %s is not usable: %w", address, lastDialErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func sshFailureLogSuffix(path string) string {
	// #nosec G304 -- path is a fixed managed-SSH log below the private tunnel state directory.
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	if len(b) > 2048 {
		b = b[len(b)-2048:]
	}
	text := strings.TrimSpace(string(b))
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || (r >= 32 && r != 127) {
			return r
		}
		return -1
	}, text)
	if text == "" {
		return ""
	}
	return ": " + text
}

func sshLocalForwardAddress(spec string) (string, bool) {
	parts := strings.Split(spec, ":")
	if len(parts) == 3 {
		return net.JoinHostPort("127.0.0.1", parts[0]), true
	}
	if len(parts) == 4 {
		return net.JoinHostPort(parts[0], parts[1]), true
	}
	return "", false
}
