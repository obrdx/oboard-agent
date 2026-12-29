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
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/OboardProject/oboard-agent/internal/model"
	"github.com/OboardProject/oboard-agent/internal/version"
)

const (
	CFMeshInstallerAPIVersion  = model.AgentCapabilityCFMeshInstaller
	CFMeshInstallerSocketUnit  = "oboard-cf-mesh-installer.socket"
	CFMeshInstallerServiceUnit = "oboard-cf-mesh-installer.service"
	CFMeshInstallerRuntimeDir  = "/run/oboard-cf-mesh-installer"
	CFMeshInstallerSocketPath  = "/run/oboard-cf-mesh-installer/installer.sock"
	CFMeshInstallerLockPath    = "/run/oboard-cf-mesh-installer/install.lock"
	cfMeshInstallerCapTTL      = 30 * time.Second
	cfMeshInstallerIdleDefault = 60 * time.Second
	cfMeshInstallerLockWait    = 5 * time.Second
)

var (
	errCFMeshInstallerUnavailable = errors.New("oboard-cf-mesh-installer 服务不可用")
	errCFMeshInstallerLockBusy    = errors.New("本机 CF Mesh 安装锁正被占用")
)

type CFMeshInstallerVersionResponse struct {
	APIVersion   string   `json:"api_version"`
	AgentVersion string   `json:"agent_version"`
	AgentBuild   string   `json:"agent_build"`
	Features     []string `json:"features,omitempty"`
}

// CFMeshInstallerEnsureRequest strictly accepts ONLY fixed enum/boolean fields:
// the local socket never accepts arbitrary repos, package names, paths, shell
// commands, or connector tokens.
type CFMeshInstallerEnsureRequest struct {
	Channel string `json:"channel,omitempty"`
	Upgrade bool   `json:"upgrade,omitempty"`
}

type CFMeshInstallerEnsureResponse struct {
	OK                  bool     `json:"ok"`
	APIVersion          string   `json:"api_version"`
	PackageName         string   `json:"package_name,omitempty"`
	ClientVersion       string   `json:"client_version,omitempty"`
	ClientChannel       string   `json:"client_channel,omitempty"`
	FailureCode         string   `json:"failure_code,omitempty"`
	Retryable           bool     `json:"retryable"`
	MissingDependencies []string `json:"missing_dependencies,omitempty"`
	Error               string   `json:"error,omitempty"`
}

func RenderCFMeshInstallerSocketUnit() string {
	return `[Unit]
Description=OBoard CF Mesh Installer Socket

[Socket]
ListenStream=/run/oboard-cf-mesh-installer/installer.sock
DirectoryMode=0700
SocketUser=root
SocketGroup=root
SocketMode=0600
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`
}

func RenderCFMeshInstallerServiceUnit(agentBinaryPath string) string {
	agentBinaryPath = filepath.Clean(strings.TrimSpace(agentBinaryPath))
	return fmt.Sprintf(`[Unit]
Description=OBoard CF Mesh Client Installer Service
Requires=%s
After=network-online.target %s

[Service]
Type=simple
User=root
Group=root
ExecStart=%s -cf-mesh-installer-serve
UMask=0022
NoNewPrivileges=false
RestrictSUIDSGID=false
PrivateTmp=true
ProtectHome=true
ProtectSystem=false
RuntimeDirectory=oboard-cf-mesh-installer
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
TimeoutStartSec=300
StandardOutput=append:/var/log/oboard-cf-mesh-installer.log
StandardError=append:/var/log/oboard-cf-mesh-installer.log
`, CFMeshInstallerSocketUnit, CFMeshInstallerSocketUnit, agentBinaryPath)
}

func writeRootUnitFileAtomic(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oboard-unit-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := cfMeshChownRoot(tmpPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// SetupCFMeshInstallerService installs root-owned systemd socket/service units
// for the isolated CF Mesh package installer, reloads systemd, enables & starts
// the socket, and verifies the live interface version. It never installs
// Cloudflare packages, registers a node, or connects CF Mesh.
func SetupCFMeshInstallerService(ctx context.Context, agentBinaryPath string) error {
	if runtime.GOOS != "linux" {
		return errors.New("cf_mesh installer service is only supported on Linux")
	}
	if os.Geteuid() != 0 {
		return errors.New("root privileges are required to install oboard-cf-mesh-installer units")
	}
	if detectServiceManager() != "systemd" {
		return errors.New("systemd is required to install oboard-cf-mesh-installer units")
	}
	agentBinaryPath = filepath.Clean(strings.TrimSpace(agentBinaryPath))
	if agentBinaryPath == "" || !filepath.IsAbs(agentBinaryPath) {
		return errors.New("agent binary path must be absolute")
	}
	if info, err := os.Stat(agentBinaryPath); err != nil || info.IsDir() {
		return fmt.Errorf("agent binary %s is unavailable", agentBinaryPath)
	}

	socketUnitPath := filepath.Join("/etc/systemd/system", CFMeshInstallerSocketUnit)
	serviceUnitPath := filepath.Join("/etc/systemd/system", CFMeshInstallerServiceUnit)
	if err := writeRootUnitFileAtomic(socketUnitPath, RenderCFMeshInstallerSocketUnit()); err != nil {
		return fmt.Errorf("write %s: %w", CFMeshInstallerSocketUnit, err)
	}
	if err := writeRootUnitFileAtomic(serviceUnitPath, RenderCFMeshInstallerServiceUnit(agentBinaryPath)); err != nil {
		return fmt.Errorf("write %s: %w", CFMeshInstallerServiceUnit, err)
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v (%s)", err, boundedCFMeshError(string(out)))
	}
	// Stop any running idle installer instance so the next request spawns with the updated binary/unit,
	// then enable and restart the socket unit so systemd always recreates /run/oboard-cf-mesh-installer/installer.sock
	// even if a previous service exit removed the runtime directory while the socket remained active.
	_ = exec.CommandContext(ctx, "systemctl", "stop", CFMeshInstallerServiceUnit).Run()
	if out, err := exec.CommandContext(ctx, "systemctl", "enable", CFMeshInstallerSocketUnit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable %s: %v (%s)", CFMeshInstallerSocketUnit, err, boundedCFMeshError(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "restart", CFMeshInstallerSocketUnit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s: %v (%s)", CFMeshInstallerSocketUnit, err, boundedCFMeshError(string(out)))
	}
	// Verify interface version via the live socket.
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ver, err := CheckCFMeshInstallerSocket(checkCtx, CFMeshInstallerSocketPath)
		cancel()
		if err == nil && ver.APIVersion == CFMeshInstallerAPIVersion {
			return nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return fmt.Errorf("校验 %s 接口版本失败: %w", CFMeshInstallerSocketUnit, lastErr)
	}
	return fmt.Errorf("校验 %s 接口版本失败", CFMeshInstallerSocketUnit)
}

func cfMeshInstallerHTTPClient(socketPath string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", socketPath)
			},
			DisableKeepAlives:  true,
			DisableCompression: true,
		},
	}
}

func CheckCFMeshInstallerSocket(ctx context.Context, socketPath string) (CFMeshInstallerVersionResponse, error) {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = CFMeshInstallerSocketPath
	}
	client := cfMeshInstallerHTTPClient(socketPath, 5*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://cf-mesh-installer/version", nil)
	if err != nil {
		return CFMeshInstallerVersionResponse{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return CFMeshInstallerVersionResponse{}, fmt.Errorf("%w: %v", errCFMeshInstallerUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return CFMeshInstallerVersionResponse{}, fmt.Errorf("%w: HTTP %d", errCFMeshInstallerUnavailable, resp.StatusCode)
	}
	var out CFMeshInstallerVersionResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return CFMeshInstallerVersionResponse{}, fmt.Errorf("%w: invalid version payload", errCFMeshInstallerUnavailable)
	}
	if out.APIVersion != CFMeshInstallerAPIVersion {
		return out, fmt.Errorf("%w: unexpected api_version %q", errCFMeshInstallerUnavailable, out.APIVersion)
	}
	return out, nil
}

func (r *Runner) cfMeshInstallerSocket() string {
	if strings.TrimSpace(r.cfMeshInstallerSocketPath) != "" {
		return strings.TrimSpace(r.cfMeshInstallerSocketPath)
	}
	return CFMeshInstallerSocketPath
}

func (r *Runner) cfMeshInstallerLock() string {
	if strings.TrimSpace(r.cfMeshInstallerLockPath) != "" {
		return strings.TrimSpace(r.cfMeshInstallerLockPath)
	}
	return CFMeshInstallerLockPath
}

func (r *Runner) invalidateCFMeshInstallerCapCache() {
	r.cfMeshInstallerCapMu.Lock()
	r.cfMeshInstallerCapAt = time.Time{}
	r.cfMeshInstallerCapOK = false
	r.cfMeshInstallerCapMu.Unlock()
}

// ensureCFMeshInstallerDuringUpgrade provisions oboard-cf-mesh-installer.{socket,service}
// during in-band Agent upgrades using the freshly verified Agent binary so existing
// hosts gain the isolated installer service before any CF Mesh activation is allowed.
func (r *Runner) ensureCFMeshInstallerDuringUpgrade(ctx context.Context, agentBinaryPath string) (string, error) {
	defer r.invalidateCFMeshInstallerCapCache()
	if r.cfMeshInstallerSetupHook != nil {
		if err := r.cfMeshInstallerSetupHook(ctx, agentBinaryPath); err != nil {
			return "failed", err
		}
		return "ready", nil
	}
	if runtime.GOOS != "linux" || !r.cfMeshIsRoot() || detectServiceManager() != "systemd" || r.stealthOn() {
		return "skipped", nil
	}
	agentBinaryPath = filepath.Clean(strings.TrimSpace(agentBinaryPath))
	if agentBinaryPath == "" || !filepath.IsAbs(agentBinaryPath) {
		return "failed", errors.New("agent binary path is not absolute")
	}
	setupCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(setupCtx, agentBinaryPath, "-cf-mesh-installer-setup", "-cf-mesh-installer-binary", agentBinaryPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "failed", fmt.Errorf("初始化 oboard-cf-mesh-installer 失败: %v (%s)", err, boundedCFMeshError(string(out)))
	}
	return "ready", nil
}

func (r *Runner) checkCFMeshInstallerReady(ctx context.Context) bool {
	r.cfMeshInstallerCapMu.Lock()
	if !r.cfMeshInstallerCapAt.IsZero() && time.Since(r.cfMeshInstallerCapAt) < cfMeshInstallerCapTTL {
		ok := r.cfMeshInstallerCapOK
		r.cfMeshInstallerCapMu.Unlock()
		return ok
	}
	r.cfMeshInstallerCapMu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := CheckCFMeshInstallerSocket(probeCtx, r.cfMeshInstallerSocket())
	ok := err == nil

	r.cfMeshInstallerCapMu.Lock()
	r.cfMeshInstallerCapOK = ok
	r.cfMeshInstallerCapAt = time.Now()
	r.cfMeshInstallerCapMu.Unlock()
	return ok
}

func (r *Runner) callCFMeshInstallerEnsure(ctx context.Context, ensureReq CFMeshInstallerEnsureRequest) (CFMeshInstallerEnsureResponse, error) {
	channel, err := normalizeCFMeshChannel(ensureReq.Channel)
	if err != nil {
		return CFMeshInstallerEnsureResponse{
			OK:         false,
			APIVersion: CFMeshInstallerAPIVersion,
			Error:      err.Error(),
		}, err
	}
	ensureReq.Channel = channel

	socketPath := r.cfMeshInstallerSocket()
	verCtx, verCancel := context.WithTimeout(ctx, 5*time.Second)
	verResp, verErr := CheckCFMeshInstallerSocket(verCtx, socketPath)
	verCancel()
	if verErr != nil {
		return CFMeshInstallerEnsureResponse{}, fmt.Errorf("%w: %v", errCFMeshInstallerUnavailable, verErr)
	}
	if ensureReq.Upgrade || ensureReq.Channel != model.CFMeshChannelStable {
		hasUpgradeFeature := false
		for _, f := range verResp.Features {
			if f == "upgrade" {
				hasUpgradeFeature = true
				break
			}
		}
		if !hasUpgradeFeature {
			return CFMeshInstallerEnsureResponse{}, fmt.Errorf("%w: 当前安装服务版本不支持切换通道或升级，请先升级 Agent", errCFMeshInstallerUnavailable)
		}
	}

	var bodyBytes []byte
	if ensureReq.Upgrade || ensureReq.Channel != model.CFMeshChannelStable {
		bodyBytes, err = json.Marshal(ensureReq)
		if err != nil {
			return CFMeshInstallerEnsureResponse{}, err
		}
	} else {
		bodyBytes = []byte(`{}`)
	}

	client := cfMeshInstallerHTTPClient(socketPath, 5*time.Minute)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://cf-mesh-installer/ensure-cf-mesh-client", bytes.NewReader(bodyBytes))
	if err != nil {
		return CFMeshInstallerEnsureResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return CFMeshInstallerEnsureResponse{}, fmt.Errorf("%w: %v", errCFMeshInstallerUnavailable, err)
	}
	defer resp.Body.Close()
	var out CFMeshInstallerEnsureResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&out); err != nil {
		return CFMeshInstallerEnsureResponse{}, fmt.Errorf("解析安装服务响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK || !out.OK {
		if out.Error == "" {
			out.Error = fmt.Sprintf("安装服务返回 HTTP %d", resp.StatusCode)
		}
		return out, errors.New(out.Error)
	}
	return out, nil
}

type cfMeshInflightCall struct {
	req  CFMeshInstallerEnsureRequest
	done chan struct{}
	resp CFMeshInstallerEnsureResponse
}

type CFMeshInstallerServer struct {
	runner      *Runner
	mu          sync.Mutex
	inflight    *cfMeshInflightCall
	activityCh  chan struct{}
	idleTimeout time.Duration
}

func NewCFMeshInstallerServer(r *Runner, idleTimeout time.Duration) *CFMeshInstallerServer {
	if r == nil {
		r = New(Config{})
	}
	if r.hostInfo.Distro.ID == "" {
		r.hostInfo = detectHostStaticInfo()
	}
	return &CFMeshInstallerServer{
		runner:      r,
		activityCh:  make(chan struct{}, 1),
		idleTimeout: idleTimeout,
	}
}

func (s *CFMeshInstallerServer) touchActivity() {
	select {
	case s.activityCh <- struct{}{}:
	default:
	}
}

func (s *CFMeshInstallerServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		s.touchActivity()
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CFMeshInstallerVersionResponse{
			APIVersion:   CFMeshInstallerAPIVersion,
			AgentVersion: version.Version,
			AgentBuild:   version.Build,
			Features:     []string{"channel_switch", "upgrade"},
		})
	})
	mux.HandleFunc("/ensure-cf-mesh-client", func(w http.ResponseWriter, r *http.Request) {
		s.touchActivity()
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Strictly reject any payload carrying repos, packages, paths, shell, or tokens.
		body, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		if err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		var ensureReq CFMeshInstallerEnsureRequest
		trimmed := strings.TrimSpace(string(body))
		if trimmed != "" {
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&ensureReq); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(CFMeshInstallerEnsureResponse{
					OK:         false,
					APIVersion: CFMeshInstallerAPIVersion,
					Error:      "安装服务仅接受受限枚举参数（channel/upgrade），拒绝自定义参数",
				})
				return
			}
			if dec.More() {
				http.Error(w, "trailing request payload rejected", http.StatusBadRequest)
				return
			}
		}
		channel, chErr := normalizeCFMeshChannel(ensureReq.Channel)
		if chErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(CFMeshInstallerEnsureResponse{
				OK:         false,
				APIVersion: CFMeshInstallerAPIVersion,
				Error:      chErr.Error(),
			})
			return
		}
		ensureReq.Channel = channel

		resp := s.coalescedEnsure(r.Context(), ensureReq)
		s.touchActivity()
		w.Header().Set("Content-Type", "application/json")
		if !resp.OK {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	return mux
}

func (s *CFMeshInstallerServer) coalescedEnsure(ctx context.Context, req CFMeshInstallerEnsureRequest) CFMeshInstallerEnsureResponse {
	for {
		s.mu.Lock()
		if s.inflight != nil {
			call := s.inflight
			same := call.req == req
			s.mu.Unlock()
			select {
			case <-call.done:
				if same {
					return call.resp
				}
				continue
			case <-ctx.Done():
				return CFMeshInstallerEnsureResponse{
					OK:          false,
					APIVersion:  CFMeshInstallerAPIVersion,
					FailureCode: model.CFMeshFailureAptBusy,
					Retryable:   true,
					Error:       "等待并发安装请求完成时超时",
				}
			}
		}
		call := &cfMeshInflightCall{req: req, done: make(chan struct{})}
		s.inflight = call
		s.mu.Unlock()

		go func() {
			execCtx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
			defer cancel()
			call.resp = s.executeEnsureUnderHostLock(execCtx, req)
			close(call.done)
			s.mu.Lock()
			if s.inflight == call {
				s.inflight = nil
			}
			s.mu.Unlock()
		}()

		select {
		case <-call.done:
			return call.resp
		case <-ctx.Done():
			return CFMeshInstallerEnsureResponse{
				OK:          false,
				APIVersion:  CFMeshInstallerAPIVersion,
				FailureCode: model.CFMeshFailureAptBusy,
				Retryable:   true,
				Error:       "等待安装任务完成超时，后台安装仍在继续，请稍后重试",
			}
		}
	}
}

func (s *CFMeshInstallerServer) executeEnsureUnderHostLock(ctx context.Context, req CFMeshInstallerEnsureRequest) CFMeshInstallerEnsureResponse {
	lockFile, err := cfMeshAcquireInstallerLock(ctx, s.runner.cfMeshInstallerLock(), cfMeshInstallerLockWait)
	if err != nil {
		code := model.CFMeshFailureInstallFailed
		retryable := true
		if errors.Is(err, errCFMeshInstallerLockBusy) {
			code = model.CFMeshFailureAptBusy
		}
		return CFMeshInstallerEnsureResponse{
			OK:          false,
			APIVersion:  CFMeshInstallerAPIVersion,
			FailureCode: code,
			Retryable:   retryable,
			Error:       boundedCFMeshError(err.Error()),
		}
	}
	defer cfMeshReleaseInstallerLock(lockFile)
	return s.runner.ensureCFMeshClientLocally(ctx, req)
}

func ServeCFMeshInstaller(ctx context.Context, r *Runner, socketPath string, idleTimeout time.Duration) error {
	if idleTimeout <= 0 {
		idleTimeout = cfMeshInstallerIdleDefault
	}
	ln, err := cfMeshSystemdSocketListener()
	if err != nil {
		return err
	}
	if ln != nil {
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
	}
	cleanupSocket := false
	if ln == nil {
		if strings.TrimSpace(socketPath) == "" {
			socketPath = CFMeshInstallerSocketPath
		}
		if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
			return err
		}
		_ = os.Remove(socketPath)
		ln, err = net.Listen("unix", socketPath)
		if err != nil {
			return err
		}
		if err := os.Chmod(socketPath, 0o600); err != nil {
			_ = ln.Close()
			_ = os.Remove(socketPath)
			return err
		}
		cleanupSocket = true
	}
	defer func() {
		_ = ln.Close()
		if cleanupSocket {
			_ = os.Remove(socketPath)
		}
	}()

	srv := NewCFMeshInstallerServer(r, idleTimeout)
	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       15 * time.Second,
	}
	httpServer.SetKeepAlivesEnabled(false)

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpServer.Serve(ln)
	}()

	timer := time.NewTimer(idleTimeout)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = httpServer.Shutdown(shutCtx)
			cancel()
			return nil
		case serveErr := <-errCh:
			if errors.Is(serveErr, http.ErrServerClosed) {
				return nil
			}
			return serveErr
		case <-srv.activityCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(idleTimeout)
		case <-timer.C:
			srv.mu.Lock()
			busy := srv.inflight != nil
			srv.mu.Unlock()
			if busy {
				timer.Reset(idleTimeout)
				continue
			}
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = httpServer.Shutdown(shutCtx)
			cancel()
			return nil
		}
	}
}
