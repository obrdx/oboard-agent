package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard-agent/internal/model"
)

func TestCheckCFMeshDistroSupport(t *testing.T) {
	supported := []struct {
		os, arch, distro, version, svc string
	}{
		{"linux", "amd64", "debian", "12", "systemd"},
		{"linux", "arm64", "debian", "13", "systemd"},
		{"linux", "amd64", "ubuntu", "22.04", "systemd"},
		{"linux", "amd64", "ubuntu", "24.04.1", "systemd"},
		{"linux", "arm64", "ubuntu", "26.04", "systemd"},
		{"linux", "amd64", "rhel", "9.4", "systemd"},
		{"linux", "arm64", "rocky", "10", "systemd"},
		{"linux", "amd64", "fedora", "43", "systemd"},
	}
	for _, tc := range supported {
		ok, reason := checkCFMeshDistroSupport(tc.os, tc.arch, tc.distro, tc.version, tc.svc)
		if !ok || reason != "" {
			t.Fatalf("expected %+v supported, got ok=%v reason=%q", tc, ok, reason)
		}
	}

	unsupported := []struct {
		os, arch, distro, version, svc string
	}{
		{"windows", "amd64", "", "", "windows-scm"},
		{"linux", "386", "debian", "12", "systemd"},
		{"linux", "amd64", "alpine", "3.20", "openrc"},
		{"linux", "amd64", "debian", "11", "systemd"},
		{"linux", "amd64", "ubuntu", "20.04", "systemd"},
		{"linux", "amd64", "arch", "", "systemd"},
	}
	for _, tc := range unsupported {
		ok, reason := checkCFMeshDistroSupport(tc.os, tc.arch, tc.distro, tc.version, tc.svc)
		if ok || reason == "" {
			t.Fatalf("expected %+v unsupported with reason, got ok=%v reason=%q", tc, ok, reason)
		}
	}
}

func TestCFMeshExternalConflictStopsActivation(t *testing.T) {
	root := true
	r := &Runner{
		hostInfo:           hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "12", ServiceManager: "systemd"}},
		cfMeshOSOverride:   "linux",
		cfMeshArchOverride: "amd64",
		cfMeshRootOverride: &root,
		cfMeshLookPath:     func(name string) bool { return name == "warp-cli" },
		cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			switch cmd {
			case "warp-cli --version":
				return "warp-cli 2026.2.1", nil
			case "warp-cli --accept-tos registration show":
				return "Account type: Team\nOrganization: foreign-org\nDevice ID: dev-123\n", nil
			case "warp-cli --accept-tos status":
				return "Status update: Connected\n", nil
			case "ip -4 route show":
				return "default via 192.0.2.1 dev eth0\n", nil
			default:
				return "", nil
			}
		},
	}
	r.config.Store(&Config{StateDir: t.TempDir()})

	res, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:       model.CFMeshActionEnvCheck,
		Organization: "my-org",
		MeshCIDR:     "100.96.0.0/12",
	})
	if err == nil || res.OK || res.ConflictReason == "" {
		t.Fatalf("expected conflict error when unmanaged WARP exists, got res=%+v err=%v", res, err)
	}
}

func TestCFMeshLifecycleAndDefaultRouteSafety(t *testing.T) {
	root := true
	registered := false
	connected := false
	hijackDefault := false
	failClosedInstalled := false
	var sawToken string

	r := &Runner{
		hostInfo:           hostStaticInfo{Distro: distroInfo{ID: "ubuntu", Version: "24.04", ServiceManager: "systemd"}},
		cfMeshOSOverride:   "linux",
		cfMeshArchOverride: "amd64",
		cfMeshRootOverride: &root,
		cfMeshLookPath:     func(name string) bool { return name == "warp-cli" },
		cfMeshDialController: func(_ context.Context, addr string) error {
			if addr != "198.51.100.5:8443" {
				return errors.New("unexpected dial addr: " + addr)
			}
			return nil
		},
		cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			switch {
			case cmd == "warp-cli --version":
				return "warp-cli 2026.5.10", nil
			case cmd == "warp-cli --accept-tos registration show":
				if !registered {
					return "Registration Missing", errors.New("exit 1")
				}
				return "Account type: Team\nOrganization: obrdx-mesh\nDevice ID: dev-99\n", nil
			case cmd == "warp-cli --accept-tos status":
				if connected {
					return "Status update: Connected\n", nil
				}
				return "Status update: Disconnected\n", nil
			case strings.HasPrefix(cmd, "warp-cli --accept-tos connector new "):
				sawToken = args[len(args)-1]
				registered = true
				return "Success", nil
			case cmd == "warp-cli --accept-tos connect":
				connected = true
				return "Success", nil
			case cmd == "warp-cli --accept-tos disconnect":
				connected = false
				return "Success", nil
			case cmd == "warp-cli --accept-tos registration delete":
				registered = false
				connected = false
				return "Success", nil
			case cmd == "ip -4 route replace unreachable 100.96.0.0/12 metric 9999":
				failClosedInstalled = true
				return "", nil
			case cmd == "ip -4 route del unreachable 100.96.0.0/12 metric 9999":
				failClosedInstalled = false
				return "", nil
			case cmd == "ip -4 route show default":
				if hijackDefault {
					return "default dev CloudflareWARP scope link\n", nil
				}
				return "default via 203.0.113.1 dev eth0\n", nil
			case cmd == "ip -6 route show default":
				return "", nil
			case cmd == "ip -4 route get 8.8.8.8":
				if hijackDefault {
					return "8.8.8.8 dev CloudflareWARP table 65743 src 100.96.12.34 uid 0\n", nil
				}
				return "8.8.8.8 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n", nil
			case cmd == "ip -4 route get 198.51.100.5":
				if hijackDefault {
					return "198.51.100.5 dev CloudflareWARP table 65743 src 100.96.12.34 uid 0\n", nil
				}
				return "198.51.100.5 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n", nil
			case cmd == "ip -4 route get 100.96.0.1":
				if connected {
					return "100.96.0.1 dev CloudflareWARP src 100.96.12.34 uid 0\n", nil
				}
				return "RTNETLINK answers: Network is unreachable\n", errors.New("exit 2")
			case cmd == "ip -4 route show":
				var b strings.Builder
				if hijackDefault {
					b.WriteString("default dev CloudflareWARP scope link\n")
				} else {
					b.WriteString("default via 203.0.113.1 dev eth0\n")
				}
				if connected {
					b.WriteString("100.96.0.0/12 dev CloudflareWARP scope link\n")
				}
				if failClosedInstalled {
					b.WriteString("unreachable 100.96.0.0/12 metric 9999\n")
				}
				return b.String(), nil
			case cmd == "ip -4 -o addr show":
				if connected {
					return "3: CloudflareWARP    inet 100.96.12.34/32 scope global CloudflareWARP\n", nil
				}
				return "2: eth0    inet 203.0.113.10/24 scope global eth0\n", nil
			default:
				return "", nil
			}
		},
	}
	r.config.Store(&Config{StateDir: t.TempDir(), ControllerAddr: "198.51.100.5:8443"})

	// 1. Register
	regRes, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:         model.CFMeshActionRegister,
		NetworkID:      1,
		Organization:   "obrdx-mesh",
		CFNodeID:       "node-uuid-1",
		MeshCIDR:       "100.96.0.0/12",
		ConnectorToken: "super-secret-connector-token",
		AcceptTOS:      true,
	})
	if err != nil || !regRes.OK || !regRes.Registered || sawToken != "super-secret-connector-token" {
		t.Fatalf("register failed: res=%+v err=%v", regRes, err)
	}

	// 2. Connect (healthy include split-tunnel)
	connRes, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:       model.CFMeshActionConnect,
		NetworkID:    1,
		Organization: "obrdx-mesh",
		CFNodeID:     "node-uuid-1",
		MeshCIDR:     "100.96.0.0/12",
	})
	if err != nil || !connRes.OK || connRes.MeshIP != "100.96.12.34" || !connRes.RouteVerified || !connRes.FailClosedRouteActive {
		t.Fatalf("connect failed: res=%+v err=%v", connRes, err)
	}

	// 3. Health report reports managed state
	health := r.cachedCFMeshHealth()
	if health == nil || !health.Managed || !health.Connected || health.MeshIP != "100.96.12.34" {
		t.Fatalf("unexpected cachedCFMeshHealth: %+v", health)
	}

	// 4. Safety check: if default route is hijacked by CloudflareWARP, connect must disconnect & fail!
	hijackDefault = true
	badConn, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:       model.CFMeshActionConnect,
		NetworkID:    1,
		Organization: "obrdx-mesh",
		CFNodeID:     "node-uuid-1",
		MeshCIDR:     "100.96.0.0/12",
	})
	if err == nil || badConn.OK || connected {
		t.Fatalf("expected safety disconnect on default-route hijack, got res=%+v err=%v connected=%v", badConn, err, connected)
	}
	hijackDefault = false

	// 5. Remove cleans up registration, fail-closed route, and local marker
	remRes, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:   model.CFMeshActionRemove,
		MeshCIDR: "100.96.0.0/12",
	})
	if err != nil || !remRes.OK || remRes.Registered || failClosedInstalled {
		t.Fatalf("remove failed: res=%+v err=%v failClosed=%v", remRes, err, failClosedInstalled)
	}
	if h := r.cachedCFMeshHealth(); h != nil {
		t.Fatalf("expected nil health after remove, got %+v", h)
	}
}

func TestProbeMeshLinkCallsKernelMeshProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/outbounds/mesh-probe" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"latency_ms": 23,
			"exit_ip":    "198.51.100.42",
		})
	}))
	defer srv.Close()

	// Route http://oboard-sb to the test server.
	transport := &http.Transport{}
	r := &Runner{
		coreClient: &http.Client{
			Transport: cfMeshRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				req2 := req.Clone(req.Context())
				req2.URL.Scheme = "http"
				req2.URL.Host = strings.TrimPrefix(srv.URL, "http://")
				return transport.RoundTrip(req2)
			}),
		},
	}
	r.config.Store(&Config{StateDir: t.TempDir()})

	res, err := r.runProbeMeshLinkTask(context.Background(), model.ProbeMeshLinkTaskPayload{
		OperationID:  "mop_1",
		MeshCIDR:     "100.96.0.0/12",
		TargetMeshIP: "100.96.0.20",
		TargetPort:   31001,
		Protocol:     "shadowsocks",
		Outbound: map[string]any{
			"type":        "shadowsocks",
			"tag":         "mesh-probe",
			"server":      "100.96.0.20",
			"server_port": 31001,
		},
	})
	if err != nil || !res.OK || !res.ProtocolVerified || res.ExitIP != "198.51.100.42" {
		t.Fatalf("probe_mesh_link failed: res=%+v err=%v", res, err)
	}
}

type cfMeshRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cfMeshRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func startTestCFMeshInstaller(t *testing.T, installerRunner *Runner) string {
	t.Helper()
	// Keep Unix socket path short on macOS (<104 bytes).
	sockDir, err := os.MkdirTemp("/tmp", "ob-cfmesh-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "i.sock")
	installerRunner.cfMeshInstallerLockPath = filepath.Join(sockDir, "i.lock")
	if installerRunner.config.Load() == nil {
		installerRunner.config.Store(&Config{StateDir: t.TempDir()})
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeCFMeshInstaller(ctx, installerRunner, sockPath, 30*time.Second)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := CheckCFMeshInstallerSocket(context.Background(), sockPath); err == nil {
			return sockPath
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("test cf-mesh installer socket did not become ready at %s", sockPath)
	return sockPath
}

func mockGPGDearmorWrite0600(args []string) error {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-o" {
			// Simulate real GPG writing 0600 output (root:root under UMask=0077).
			return os.WriteFile(args[i+1], []byte("binary-gpg-keyring-bytes"), 0o600)
		}
	}
	return errors.New("missing -o arg")
}

func TestCFMeshAptInstallAutoFixesMissingDeps(t *testing.T) {
	root := true
	hasGPG := false
	hasCACerts := false
	hasWarpCLI := false
	var commands []string
	rootDir := t.TempDir()

	installerRunner := &Runner{
		hostInfo:               hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
		cfMeshOSOverride:       "linux",
		cfMeshArchOverride:     "amd64",
		cfMeshRootOverride:     &root,
		cfMeshCodenameOverride: "trixie",
		cfMeshRootDir:          rootDir,
		cfMeshLookPath: func(name string) bool {
			switch name {
			case "apt-get":
				return true
			case "gpg":
				return hasGPG
			case "warp-cli":
				return hasWarpCLI
			default:
				return false
			}
		},
		cfMeshFileExists: func(path string) bool {
			if path == "/etc/ssl/certs/ca-certificates.crt" {
				return hasCACerts
			}
			return false
		},
		cfMeshFetchURL: func(_ context.Context, rawURL string, _ int64) ([]byte, error) {
			if rawURL != cfMeshGPGKeyURL {
				return nil, errors.New("unexpected url: " + rawURL)
			}
			return []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----\n"), nil
		},
		cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			commands = append(commands, cmd)
			switch {
			case cmd == "apt-get install -y -qq gnupg ca-certificates":
				if _, err := os.Stat(filepath.Join(rootDir, strings.TrimPrefix(cfMeshAPTSourcesPath, "/"))); err == nil {
					t.Fatalf("cloudflare APT source must not be written before missing deps are installed")
				}
				hasGPG = true
				hasCACerts = true
				return "", nil
			case strings.HasPrefix(cmd, "gpg --yes --dearmor -o "):
				if !hasGPG {
					return "gpg not found", errors.New("exit 127")
				}
				if err := mockGPGDearmorWrite0600(args); err != nil {
					return err.Error(), err
				}
				return "", nil
			case cmd == "apt-get install -y -qq cloudflare-warp":
				hasWarpCLI = true
				return "", nil
			case cmd == "warp-cli --version":
				return "warp-cli 2026.5.10", nil
			case cmd == "systemctl cat warp-svc":
				return "[Unit]\nDescription=Cloudflare Zero Trust Client Daemon\n", nil
			default:
				return "", nil
			}
		},
	}
	sockPath := startTestCFMeshInstaller(t, installerRunner)

	// Resident Agent (KT scenario: never runs apt-get or gpg in-process!)
	resident := &Runner{
		hostInfo:                  hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
		cfMeshOSOverride:          "linux",
		cfMeshArchOverride:        "amd64",
		cfMeshRootOverride:        &root,
		cfMeshInstallerSocketPath: sockPath,
		cfMeshLookPath: func(name string) bool {
			return name == "warp-cli" && hasWarpCLI
		},
		cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
			if name == "apt-get" || name == "gpg" {
				t.Fatalf("resident Agent must NEVER invoke %s directly: %v", name, args)
			}
			cmd := name + " " + strings.Join(args, " ")
			switch cmd {
			case "warp-cli --version":
				return "warp-cli 2026.5.10", nil
			case "systemctl cat warp-svc":
				return "[Unit]\nDescription=Cloudflare Zero Trust Client Daemon\n", nil
			case "ip -4 route show":
				return "default via 203.0.113.1 dev eth0\n", nil
			default:
				return "", nil
			}
		},
	}
	resident.config.Store(&Config{StateDir: t.TempDir()})

	res, err := resident.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:       model.CFMeshActionInstall,
		Organization: "obrdx-mesh",
		MeshCIDR:     "100.96.0.0/12",
	})
	if err != nil || !res.OK || !res.Installed || res.PackageName != "cloudflare-warp" || !res.InstallerReady {
		t.Fatalf("expected apt install via socket service to succeed, got res=%+v err=%v", res, err)
	}
	keyringPath := filepath.Join(rootDir, strings.TrimPrefix(cfMeshAPTKeyringPath, "/"))
	info, err := os.Stat(keyringPath)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("expected keyring published with 0644, got stat=%v err=%v", info, err)
	}
	sourcesRaw, err := os.ReadFile(filepath.Join(rootDir, strings.TrimPrefix(cfMeshAPTSourcesPath, "/")))
	if err != nil {
		t.Fatalf("expected cloudflare-client.list written: %v", err)
	}
	if !strings.Contains(string(sourcesRaw), "signed-by="+cfMeshAPTKeyringPath) || strings.Contains(string(sourcesRaw), "trusted=yes") {
		t.Fatalf("unexpected APT source content: %q", string(sourcesRaw))
	}
	for _, cmd := range commands {
		if strings.Contains(cmd, "allow-unauthenticated") {
			t.Fatalf("must never bypass APT signature verification, saw %q", cmd)
		}
	}
}

func TestCFMeshAptInstallMissingDepFailureStopsCleanly(t *testing.T) {
	root := true
	rootDir := t.TempDir()

	installerRunner := &Runner{
		hostInfo:               hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
		cfMeshOSOverride:       "linux",
		cfMeshArchOverride:     "amd64",
		cfMeshRootOverride:     &root,
		cfMeshCodenameOverride: "trixie",
		cfMeshRootDir:          rootDir,
		cfMeshLookPath: func(name string) bool {
			return name == "apt-get"
		},
		cfMeshFileExists: func(path string) bool {
			return path == "/etc/ssl/certs/ca-certificates.crt"
		},
		cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			if cmd == "apt-get install -y -qq gnupg" {
				return "E: Unable to locate package gnupg", errors.New("exit 100")
			}
			return "", nil
		},
	}
	sockPath := startTestCFMeshInstaller(t, installerRunner)

	resident := &Runner{
		hostInfo:                  hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
		cfMeshOSOverride:          "linux",
		cfMeshArchOverride:        "amd64",
		cfMeshRootOverride:        &root,
		cfMeshInstallerSocketPath: sockPath,
		cfMeshLookPath:            func(string) bool { return false },
		cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
			if name == "ip" {
				return "default via 203.0.113.1 dev eth0\n", nil
			}
			return "", nil
		},
	}
	resident.config.Store(&Config{StateDir: t.TempDir()})

	res, err := resident.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:       model.CFMeshActionInstall,
		Organization: "obrdx-mesh",
		MeshCIDR:     "100.96.0.0/12",
	})
	if err == nil || res.OK {
		t.Fatalf("expected missing_dependency error, got res=%+v err=%v", res, err)
	}
	if res.FailureCode != model.CFMeshFailureMissingDependency || !res.Retryable || len(res.MissingDependencies) != 1 || res.MissingDependencies[0] != "gnupg" {
		t.Fatalf("unexpected failure classification: %+v", res)
	}
	if _, statErr := os.Stat(filepath.Join(rootDir, strings.TrimPrefix(cfMeshAPTSourcesPath, "/"))); statErr == nil {
		t.Fatalf("cloudflare-client.list must not be written when dependency install fails")
	}
}

func TestCFMeshConnectPolicyRouteAndControllerDialRollback(t *testing.T) {
	cases := []struct {
		name              string
		ipv6Enabled       bool
		hijackCtrlV4      bool
		hijackPublicV4    bool
		hijackPublicV6    bool
		controllerDialErr error
		checkResult       func(t *testing.T, res model.CFMeshManageTaskResult)
	}{
		{
			name:         "policy route hijacks controller IPv4 while main table looks clean",
			hijackCtrlV4: true,
			checkResult: func(t *testing.T, res model.CFMeshManageTaskResult) {
				if res.ControllerRouteIntact {
					t.Fatalf("expected ControllerRouteIntact=false, got %+v", res)
				}
			},
		},
		{
			name:           "policy route hijacks public IPv4 while main table looks clean",
			hijackPublicV4: true,
			checkResult: func(t *testing.T, res model.CFMeshManageTaskResult) {
				if res.PublicIPv4RouteIntact {
					t.Fatalf("expected PublicIPv4RouteIntact=false, got %+v", res)
				}
			},
		},
		{
			name:           "policy route hijacks public IPv6",
			ipv6Enabled:    true,
			hijackPublicV6: true,
			checkResult: func(t *testing.T, res model.CFMeshManageTaskResult) {
				if res.PublicIPv6RouteIntact {
					t.Fatalf("expected PublicIPv6RouteIntact=false, got %+v", res)
				}
			},
		},
		{
			name:              "controller dial fails after connect",
			controllerDialErr: errors.New("connection timed out"),
			checkResult: func(t *testing.T, res model.CFMeshManageTaskResult) {
				if res.ControllerDialOK {
					t.Fatalf("expected ControllerDialOK=false, got %+v", res)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := true
			connected := false
			disconnectCalls := 0

			r := &Runner{
				hostInfo:           hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
				cfMeshOSOverride:   "linux",
				cfMeshArchOverride: "amd64",
				cfMeshRootOverride: &root,
				cfMeshLookPath:     func(name string) bool { return name == "warp-cli" },
				cfMeshResolveIP: func(_ context.Context, host string) ([]netip.Addr, error) {
					if host == "panel.example.com" {
						return []netip.Addr{
							netip.MustParseAddr("198.51.100.5"),
							netip.MustParseAddr("2001:db8::5"),
						}, nil
					}
					return nil, errors.New("unknown host")
				},
				cfMeshDialController: func(_ context.Context, _ string) error {
					return tc.controllerDialErr
				},
				cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
					cmd := name + " " + strings.Join(args, " ")
					switch cmd {
					case "warp-cli --version":
						return "warp-cli 2026.5.10", nil
					case "warp-cli --accept-tos registration show":
						return "Account type: Team\nOrganization: obrdx-mesh\nDevice ID: dev-99\n", nil
					case "warp-cli --accept-tos status":
						if connected {
							return "Status update: Connected\n", nil
						}
						return "Status update: Disconnected\n", nil
					case "warp-cli --accept-tos connect":
						connected = true
						return "Success", nil
					case "warp-cli --accept-tos disconnect":
						connected = false
						disconnectCalls++
						return "Success", nil
					case "ip -4 route show":
						// Main table intentionally stays completely clean to simulate policy routing!
						if connected {
							return "default via 203.0.113.1 dev eth0\n100.96.0.0/12 dev CloudflareWARP scope link\nunreachable 100.96.0.0/12 metric 9999\n", nil
						}
						return "default via 203.0.113.1 dev eth0\n", nil
					case "ip -4 route show default":
						return "default via 203.0.113.1 dev eth0\n", nil
					case "ip -6 route show default":
						if tc.ipv6Enabled {
							return "default via fe80::1 dev eth0\n", nil
						}
						return "", nil
					case "ip -4 -o addr show":
						if connected {
							return "3: CloudflareWARP    inet 100.96.12.34/32 scope global CloudflareWARP\n", nil
						}
						return "2: eth0    inet 203.0.113.10/24 scope global eth0\n", nil
					case "ip -4 route get 8.8.8.8":
						if connected && tc.hijackPublicV4 {
							return "8.8.8.8 dev CloudflareWARP table 65743 src 100.96.12.34 uid 0\n", nil
						}
						return "8.8.8.8 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n", nil
					case "ip -4 route get 198.51.100.5":
						if connected && tc.hijackCtrlV4 {
							return "198.51.100.5 dev CloudflareWARP table 65743 src 100.96.12.34 uid 0\n", nil
						}
						return "198.51.100.5 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n", nil
					case "ip -6 route get 2001:4860:4860::8888":
						if connected && tc.hijackPublicV6 {
							return "2001:4860:4860::8888 dev CloudflareWARP table 65743 src fd01::1 uid 0\n", nil
						}
						return "2001:4860:4860::8888 via fe80::1 dev eth0 src 2001:db8::10 uid 0\n", nil
					case "ip -6 route get 2001:db8::5":
						return "2001:db8::5 via fe80::1 dev eth0 src 2001:db8::10 uid 0\n", nil
					case "ip -4 route get 100.96.0.1":
						return "100.96.0.1 dev CloudflareWARP src 100.96.12.34 uid 0\n", nil
					default:
						return "", nil
					}
				},
			}
			stateDir := t.TempDir()
			r.config.Store(&Config{StateDir: stateDir, ControllerAddr: "panel.example.com:8443"})
			if err := r.saveCFMeshLocalState(cfMeshLocalState{
				NetworkID:    1,
				Organization: "obrdx-mesh",
				CFNodeID:     "node-1",
				MeshCIDR:     "100.96.0.0/12",
			}); err != nil {
				t.Fatalf("saveCFMeshLocalState: %v", err)
			}

			res, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
				Action:       model.CFMeshActionConnect,
				NetworkID:    1,
				Organization: "obrdx-mesh",
				CFNodeID:     "node-1",
				MeshCIDR:     "100.96.0.0/12",
			})
			if err == nil || res.OK || connected || disconnectCalls == 0 {
				t.Fatalf("expected rollback disconnect, got res=%+v err=%v connected=%v disconnectCalls=%d", res, err, connected, disconnectCalls)
			}
			if res.FailureCode != model.CFMeshFailureRouteVerification || !res.Retryable {
				t.Fatalf("expected route_verification_failed retryable=true, got %+v", res)
			}
			tc.checkResult(t, res)
		})
	}
}

func TestCFMeshPreferHeadlessPackageOnFreshInstall(t *testing.T) {
	t.Run("debian prefers cloudflare-mesh when repo provides it", func(t *testing.T) {
		root := true
		hasWarpCLI := false
		installedPkg := ""
		installerRunner := &Runner{
			hostInfo:               hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
			cfMeshOSOverride:       "linux",
			cfMeshArchOverride:     "amd64",
			cfMeshRootOverride:     &root,
			cfMeshCodenameOverride: "trixie",
			cfMeshRootDir:          t.TempDir(),
			cfMeshLookPath: func(name string) bool {
				return name == "apt-get" || name == "gpg" || (name == "warp-cli" && hasWarpCLI)
			},
			cfMeshFileExists: func(path string) bool { return path == "/etc/ssl/certs/ca-certificates.crt" },
			cfMeshFetchURL:   func(_ context.Context, _ string, _ int64) ([]byte, error) { return []byte("key"), nil },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				switch {
				case strings.HasPrefix(cmd, "gpg --yes --dearmor -o "):
					if err := mockGPGDearmorWrite0600(args); err != nil {
						return err.Error(), err
					}
					return "", nil
				case cmd == "apt-cache show cloudflare-mesh":
					return "Package: cloudflare-mesh\nVersion: 2026.5.10\n", nil
				case strings.HasPrefix(cmd, "apt-get install -y -qq "):
					installedPkg = args[len(args)-1]
					hasWarpCLI = true
					return "", nil
				case cmd == "warp-cli --version":
					return "warp-cli 2026.5.10", nil
				case cmd == "systemctl cat warp-svc":
					return "[Unit]\n", nil
				default:
					return "", nil
				}
			},
		}
		sockPath := startTestCFMeshInstaller(t, installerRunner)
		resident := &Runner{
			hostInfo:                  hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
			cfMeshOSOverride:          "linux",
			cfMeshArchOverride:        "amd64",
			cfMeshRootOverride:        &root,
			cfMeshInstallerSocketPath: sockPath,
			cfMeshLookPath:            func(name string) bool { return name == "warp-cli" && hasWarpCLI },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				switch cmd {
				case "warp-cli --version":
					return "warp-cli 2026.5.10", nil
				case "systemctl cat warp-svc":
					return "[Unit]\n", nil
				case "ip -4 route show":
					return "default via 203.0.113.1 dev eth0\n", nil
				default:
					return "", nil
				}
			},
		}
		resident.config.Store(&Config{StateDir: t.TempDir()})
		res, err := resident.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
			Action:   model.CFMeshActionInstall,
			MeshCIDR: "100.96.0.0/12",
		})
		if err != nil || !res.OK || installedPkg != "cloudflare-mesh" || res.PackageName != "cloudflare-mesh" {
			t.Fatalf("expected cloudflare-mesh installed, got pkg=%q res=%+v err=%v", installedPkg, res, err)
		}
	})

	t.Run("rhel prefers cloudflare-mesh when dnf info provides it", func(t *testing.T) {
		root := true
		hasWarpCLI := false
		installedPkg := ""
		installerRunner := &Runner{
			hostInfo:           hostStaticInfo{Distro: distroInfo{ID: "rocky", Version: "9.4", ServiceManager: "systemd"}},
			cfMeshOSOverride:   "linux",
			cfMeshArchOverride: "amd64",
			cfMeshRootOverride: &root,
			cfMeshRootDir:      t.TempDir(),
			cfMeshLookPath: func(name string) bool {
				return name == "dnf" || (name == "warp-cli" && hasWarpCLI)
			},
			cfMeshFileExists: func(path string) bool { return path == "/etc/pki/tls/certs/ca-bundle.crt" },
			cfMeshFetchURL:   func(_ context.Context, _ string, _ int64) ([]byte, error) { return []byte("[cloudflare-warp]\n"), nil },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				switch {
				case cmd == "dnf info cloudflare-mesh":
					return "Name : cloudflare-mesh\nVersion : 2026.5.10\n", nil
				case strings.HasPrefix(cmd, "dnf install -y "):
					installedPkg = args[len(args)-1]
					hasWarpCLI = true
					return "", nil
				case cmd == "warp-cli --version":
					return "warp-cli 2026.5.10", nil
				case cmd == "systemctl cat warp-svc":
					return "[Unit]\n", nil
				default:
					return "", nil
				}
			},
		}
		sockPath := startTestCFMeshInstaller(t, installerRunner)
		resident := &Runner{
			hostInfo:                  hostStaticInfo{Distro: distroInfo{ID: "rocky", Version: "9.4", ServiceManager: "systemd"}},
			cfMeshOSOverride:          "linux",
			cfMeshArchOverride:        "amd64",
			cfMeshRootOverride:        &root,
			cfMeshInstallerSocketPath: sockPath,
			cfMeshLookPath:            func(name string) bool { return name == "warp-cli" && hasWarpCLI },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				switch cmd {
				case "warp-cli --version":
					return "warp-cli 2026.5.10", nil
				case "systemctl cat warp-svc":
					return "[Unit]\n", nil
				case "ip -4 route show":
					return "default via 203.0.113.1 dev eth0\n", nil
				default:
					return "", nil
				}
			},
		}
		resident.config.Store(&Config{StateDir: t.TempDir()})
		res, err := resident.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
			Action:   model.CFMeshActionInstall,
			MeshCIDR: "100.96.0.0/12",
		})
		if err != nil || !res.OK || installedPkg != "cloudflare-mesh" || res.PackageName != "cloudflare-mesh" {
			t.Fatalf("expected cloudflare-mesh installed on rocky, got pkg=%q res=%+v err=%v", installedPkg, res, err)
		}
	})

	t.Run("existing installed warp-cli is preserved without uninstall or replacement", func(t *testing.T) {
		root := true
		r := &Runner{
			hostInfo:                  hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
			cfMeshOSOverride:          "linux",
			cfMeshArchOverride:        "amd64",
			cfMeshRootOverride:        &root,
			cfMeshInstallerSocketPath: filepath.Join(t.TempDir(), "nonexistent.sock"),
			cfMeshLookPath:            func(name string) bool { return name == "warp-cli" || name == "apt-get" },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				if name == "apt-get" || name == "apt-cache" {
					t.Fatalf("existing client must not trigger package manager call: %s %v", name, args)
				}
				cmd := name + " " + strings.Join(args, " ")
				switch cmd {
				case "warp-cli --version":
					return "warp-cli 2026.4.1", nil
				case "warp-cli --accept-tos registration show":
					return "Registration Missing", errors.New("exit 1")
				case "warp-cli --accept-tos status":
					return "Status update: Disconnected", nil
				case "systemctl cat warp-svc":
					return "[Unit]\n", nil
				case "ip -4 route show":
					return "default via 203.0.113.1 dev eth0\n", nil
				default:
					return "", nil
				}
			},
		}
		r.config.Store(&Config{StateDir: t.TempDir()})
		res, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
			Action:   model.CFMeshActionInstall,
			MeshCIDR: "100.96.0.0/12",
		})
		if err != nil || !res.OK || !res.Installed {
			t.Fatalf("expected existing client preserved, got res=%+v err=%v", res, err)
		}
	})
}

func TestCFMeshKeyringRepairsExisting0600AndRepeatsCleanly(t *testing.T) {
	root := true
	rootDir := t.TempDir()
	keyringPath := filepath.Join(rootDir, strings.TrimPrefix(cfMeshAPTKeyringPath, "/"))
	if err := os.MkdirAll(filepath.Dir(keyringPath), 0o755); err != nil {
		t.Fatal(err)
	}
	// YT scenario: preexisting broken 0600 keyring from older install.
	if err := os.WriteFile(keyringPath, []byte("old-0600-keyring"), 0o600); err != nil {
		t.Fatal(err)
	}

	aptReadableChecks := 0
	r := &Runner{
		hostInfo:               hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
		cfMeshOSOverride:       "linux",
		cfMeshArchOverride:     "amd64",
		cfMeshRootOverride:     &root,
		cfMeshCodenameOverride: "trixie",
		cfMeshRootDir:          rootDir,
		cfMeshLookPath:         func(name string) bool { return name == "apt-get" || name == "gpg" },
		cfMeshFileExists:       func(path string) bool { return path == "/etc/ssl/certs/ca-certificates.crt" },
		cfMeshFetchURL:         func(_ context.Context, _ string, _ int64) ([]byte, error) { return []byte("asc-key"), nil },
		cfMeshVerifyAptReadable: func(ctx context.Context, path string) error {
			aptReadableChecks++
			return cfMeshVerifyKeyringReadableByAptOS(ctx, path)
		},
		cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			switch {
			case strings.HasPrefix(cmd, "gpg --yes --dearmor -o "):
				// Ensure GPG never writes directly to final keyringPath!
				for i := 0; i+1 < len(args); i++ {
					if args[i] == "-o" && args[i+1] == keyringPath {
						t.Fatalf("gpg --dearmor must write to isolated temp dir, not directly to %s", keyringPath)
					}
				}
				if err := mockGPGDearmorWrite0600(args); err != nil {
					return err.Error(), err
				}
				return "", nil
			case cmd == "apt-get update -qq":
				info, err := os.Stat(keyringPath)
				if err != nil || info.Mode().Perm() != 0o644 {
					t.Fatalf("keyring must be 0644 before apt-get update, got info=%v err=%v", info, err)
				}
				return "", nil
			case cmd == "apt-cache show cloudflare-mesh":
				return "Package: cloudflare-mesh\n", nil
			default:
				return "", nil
			}
		},
	}

	// Run twice consecutively (YT acceptance gate: both runs leave 0644 and _apt readable).
	for attempt := 1; attempt <= 2; attempt++ {
		pkg, err := r.installCloudflareAptPackage(context.Background(), "trixie", model.CFMeshChannelStable, false)
		if err != nil || pkg != "cloudflare-mesh" {
			t.Fatalf("attempt %d failed: pkg=%q err=%v", attempt, pkg, err)
		}
		info, err := os.Stat(keyringPath)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("attempt %d: expected keyring mode 0644, got %v err=%v", attempt, info, err)
		}
	}
	if aptReadableChecks != 2 {
		t.Fatalf("expected 2 _apt readability checks, got %d", aptReadableChecks)
	}
}

func TestCFMeshKeyringFailureDoesNotPublishOrRunAptUpdate(t *testing.T) {
	t.Run("gpg dearmor error keeps keyring untouched and skips apt-get update", func(t *testing.T) {
		root := true
		rootDir := t.TempDir()
		aptUpdateCalled := false
		r := &Runner{
			cfMeshRootOverride: &root,
			cfMeshRootDir:      rootDir,
			cfMeshLookPath:     func(name string) bool { return name == "apt-get" || name == "gpg" },
			cfMeshFileExists:   func(path string) bool { return path == "/etc/ssl/certs/ca-certificates.crt" },
			cfMeshFetchURL:     func(_ context.Context, _ string, _ int64) ([]byte, error) { return []byte("bad-key"), nil },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				if strings.HasPrefix(cmd, "gpg --yes --dearmor") {
					return "gpg: no valid OpenPGP data found", errors.New("exit 2")
				}
				if cmd == "apt-get update -qq" {
					aptUpdateCalled = true
				}
				return "", nil
			},
		}
		_, err := r.installCloudflareAptPackage(context.Background(), "trixie", model.CFMeshChannelStable, false)
		var typed *cfMeshTypedError
		if !errors.As(err, &typed) || typed.Code != model.CFMeshFailureAptSignatureFailed || typed.Retryable {
			t.Fatalf("expected non-retryable apt_signature_failed, got err=%v", err)
		}
		if aptUpdateCalled {
			t.Fatalf("apt-get update must not run when gpg dearmor fails")
		}
		if _, statErr := os.Stat(filepath.Join(rootDir, strings.TrimPrefix(cfMeshAPTKeyringPath, "/"))); statErr == nil {
			t.Fatalf("formal keyring must not be published when gpg dearmor fails")
		}
	})

	t.Run("unreadable keyring by _apt skips apt-get update", func(t *testing.T) {
		root := true
		rootDir := t.TempDir()
		aptUpdateCalled := false
		r := &Runner{
			cfMeshRootOverride: &root,
			cfMeshRootDir:      rootDir,
			cfMeshLookPath:     func(name string) bool { return name == "apt-get" || name == "gpg" },
			cfMeshFileExists:   func(path string) bool { return path == "/etc/ssl/certs/ca-certificates.crt" },
			cfMeshFetchURL:     func(_ context.Context, _ string, _ int64) ([]byte, error) { return []byte("key"), nil },
			cfMeshVerifyAptReadable: func(_ context.Context, _ string) error {
				return errors.New("_apt cannot read keyring")
			},
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				if strings.HasPrefix(cmd, "gpg --yes --dearmor") {
					_ = mockGPGDearmorWrite0600(args)
					return "", nil
				}
				if cmd == "apt-get update -qq" {
					aptUpdateCalled = true
				}
				return "", nil
			},
		}
		_, err := r.installCloudflareAptPackage(context.Background(), "trixie", model.CFMeshChannelStable, false)
		var typed *cfMeshTypedError
		if !errors.As(err, &typed) || typed.Code != model.CFMeshFailureAptSignatureFailed || typed.Retryable {
			t.Fatalf("expected non-retryable apt_signature_failed, got err=%v", err)
		}
		if aptUpdateCalled {
			t.Fatalf("apt-get update must not run when _apt readability check fails")
		}
	})
}

func TestCFMeshInstallerUnavailableNeverFallsBackToResidentAPT(t *testing.T) {
	root := true
	resident := &Runner{
		hostInfo:                  hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
		cfMeshOSOverride:          "linux",
		cfMeshArchOverride:        "amd64",
		cfMeshRootOverride:        &root,
		cfMeshInstallerSocketPath: filepath.Join(t.TempDir(), "missing.sock"),
		cfMeshLookPath:            func(name string) bool { return name == "apt-get" || name == "gpg" },
		cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
			if name == "apt-get" || name == "gpg" {
				t.Fatalf("resident Agent must NEVER fall back to in-process %s", name)
			}
			if name == "ip" {
				return "default via 203.0.113.1 dev eth0\n", nil
			}
			return "", nil
		},
	}
	resident.config.Store(&Config{StateDir: t.TempDir()})

	if slices.Contains(resident.agentCapabilities(nil), model.AgentCapabilityCFMeshInstaller) {
		t.Fatalf("must not advertise cf_mesh_installer_v1 when socket is unavailable")
	}

	res, err := resident.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:   model.CFMeshActionInstall,
		MeshCIDR: "100.96.0.0/12",
	})
	if err == nil || res.OK {
		t.Fatalf("expected installer_unavailable error, got res=%+v err=%v", res, err)
	}
	if res.FailureCode != model.CFMeshFailureInstallerUnavailable || res.Retryable {
		t.Fatalf("expected non-retryable installer_unavailable (NOT missing_dependency), got %+v", res)
	}
}

func TestCFMeshInstallerContractCoalescingAndAptErrorClassification(t *testing.T) {
	t.Run("rejects arbitrary parameters and coalesces concurrent requests", func(t *testing.T) {
		root := true
		hasWarpCLI := false
		var installCalls atomic.Int32
		installerRunner := &Runner{
			hostInfo:               hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
			cfMeshOSOverride:       "linux",
			cfMeshArchOverride:     "amd64",
			cfMeshRootOverride:     &root,
			cfMeshCodenameOverride: "trixie",
			cfMeshRootDir:          t.TempDir(),
			cfMeshLookPath:         func(name string) bool { return name == "apt-get" || name == "gpg" || (name == "warp-cli" && hasWarpCLI) },
			cfMeshFileExists:       func(path string) bool { return path == "/etc/ssl/certs/ca-certificates.crt" },
			cfMeshFetchURL:         func(_ context.Context, _ string, _ int64) ([]byte, error) { return []byte("key"), nil },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				switch {
				case strings.HasPrefix(cmd, "gpg --yes --dearmor -o "):
					_ = mockGPGDearmorWrite0600(args)
					return "", nil
				case cmd == "apt-cache show cloudflare-mesh":
					return "Package: cloudflare-mesh\n", nil
				case cmd == "apt-get install -y -qq cloudflare-mesh":
					installCalls.Add(1)
					time.Sleep(150 * time.Millisecond)
					hasWarpCLI = true
					return "", nil
				case cmd == "warp-cli --version":
					return "warp-cli 2026.5.10", nil
				case cmd == "systemctl cat warp-svc":
					return "[Unit]\n", nil
				default:
					return "", nil
				}
			},
		}
		sockPath := startTestCFMeshInstaller(t, installerRunner)

		// Dynamic capability advertised once socket responds cf_mesh_installer_v1.
		resident := &Runner{cfMeshInstallerSocketPath: sockPath}
		resident.config.Store(&Config{StateDir: t.TempDir()})
		if !slices.Contains(resident.agentCapabilities(nil), model.AgentCapabilityCFMeshInstaller) {
			t.Fatalf("expected cf_mesh_installer_v1 advertised when socket is live")
		}

		// Fixed API rejects custom repo/package/shell/token fields with HTTP 400.
		client := cfMeshInstallerHTTPClient(sockPath, 5*time.Second)
		badReq, _ := http.NewRequest(http.MethodPost, "http://cf-mesh-installer/ensure-cf-mesh-client", bytes.NewReader([]byte(`{"repo":"https://evil.example","package":"bash","token":"secret"}`)))
		badResp, err := client.Do(badReq)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400 rejecting custom params, got %d", badResp.StatusCode)
		}

		// Concurrent requests coalesce to 1 package install!
		var wg sync.WaitGroup
		errs := make(chan error, 3)
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := resident.callCFMeshInstallerEnsure(context.Background(), CFMeshInstallerEnsureRequest{})
				if err != nil || !resp.OK || resp.PackageName != "cloudflare-mesh" {
					errs <- errors.New("concurrent ensure failed")
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		if installCalls.Load() != 1 {
			t.Fatalf("expected concurrent ensure calls coalesced into 1 install, got %d", installCalls.Load())
		}
	})

	t.Run("classifies apt_busy as retryable and apt_signature_failed as non-retryable", func(t *testing.T) {
		codeBusy, retryBusy := classifyAptCommandError("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 421", errors.New("exit 100"))
		if codeBusy != model.CFMeshFailureAptBusy || !retryBusy {
			t.Fatalf("expected apt_busy retryable=true, got %q %v", codeBusy, retryBusy)
		}
		codeSig, retrySig := classifyAptCommandError("Err:4 https://pkg.cloudflareclient.com trixie InRelease\n  The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 1234", errors.New("exit 100"))
		if codeSig != model.CFMeshFailureAptSignatureFailed || retrySig {
			t.Fatalf("expected apt_signature_failed retryable=false, got %q %v", codeSig, retrySig)
		}
	})

	t.Run("renders hardened root-managed installer units", func(t *testing.T) {
		sockUnit := RenderCFMeshInstallerSocketUnit()
		if !strings.Contains(sockUnit, "DirectoryMode=0700") || !strings.Contains(sockUnit, "SocketMode=0600") || !strings.Contains(sockUnit, "SocketUser=root") {
			t.Fatalf("unexpected socket unit:\n%s", sockUnit)
		}
		svcUnit := RenderCFMeshInstallerServiceUnit("/usr/local/bin/oboard-agent")
		if !strings.Contains(svcUnit, "UMask=0022") || !strings.Contains(svcUnit, "NoNewPrivileges=false") || !strings.Contains(svcUnit, "RestrictSUIDSGID=false") || !strings.Contains(svcUnit, "RuntimeDirectoryPreserve=yes") || !strings.Contains(svcUnit, "ExecStart=/usr/local/bin/oboard-agent -cf-mesh-installer-serve") {
			t.Fatalf("unexpected service unit:\n%s", svcUnit)
		}
	})
}

func TestCFMeshInstallerUpgradeFlowCallsSetupBeforeRestart(t *testing.T) {
	var setupCalledWith string
	r := New(Config{StateDir: t.TempDir(), RestartCommand: "none"})
	r.cfMeshInstallerSetupHook = func(_ context.Context, agentBinary string) error {
		setupCalledWith = agentBinary
		return nil
	}
	targets := signedReleaseTargets{
		Agent: "/usr/local/bin/oboard-agent",
		Core:  "/usr/local/bin/oboard-sb",
		Realm: "/usr/local/bin/oboard-realm",
	}
	res, err := r.updateAgentResult(nil, releaseInstallOutcome{}, "panel", "https://panel.example.com", model.UpdateAgentTaskPayload{}, targets, "old", "old-core")
	if err != nil {
		t.Fatalf("expected updateAgentResult success, got err=%v res=%+v", err, res)
	}
	if setupCalledWith != "/usr/local/bin/oboard-agent" {
		t.Fatalf("expected cf-mesh installer setup called with new binary, got %q", setupCalledWith)
	}
	if res["cf_mesh_installer"] != "ready" {
		t.Fatalf("expected cf_mesh_installer=ready in task result, got %+v", res)
	}

	// If installer setup fails, updateAgentResult records failure without blocking Agent restart.
	r.cfMeshInstallerSetupHook = func(_ context.Context, _ string) error {
		return errors.New("systemctl daemon-reload failed")
	}
	res2, err2 := r.updateAgentResult(nil, releaseInstallOutcome{}, "panel", "https://panel.example.com", model.UpdateAgentTaskPayload{}, targets, "old", "old-core")
	if err2 != nil {
		t.Fatalf("installer setup warning should not block Agent restart, got err=%v", err2)
	}
	if res2["cf_mesh_installer"] != "failed" || res2["cf_mesh_installer_error"] == "" {
		t.Fatalf("expected cf_mesh_installer=failed with error note, got %+v", res2)
	}
}

func TestProbeMeshLinkLatencyMode(t *testing.T) {
	t.Run("measures ICMP latency stats over CloudflareWARP", func(t *testing.T) {
		r := &Runner{
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				if name == "ip" && strings.Join(args, " ") == "-4 route get 100.96.0.20" {
					return "100.96.0.20 dev CloudflareWARP src 100.96.0.10 uid 0\n", nil
				}
				return "", nil
			},
			cfMeshLatencyProbeFunc: func(_ context.Context, host string, port, count int, _, _ time.Duration) ([]int64, []string) {
				if host != "100.96.0.20" || port != 0 || count != 4 {
					t.Fatalf("unexpected probe args host=%q port=%d count=%d", host, port, count)
				}
				return []int64{22, 26, 24}, []string{"目标未响应"}
			},
		}
		r.config.Store(&Config{StateDir: t.TempDir()})
		res, err := r.runProbeMeshLinkTask(context.Background(), model.ProbeMeshLinkTaskPayload{
			Mode:         "latency",
			SampleCount:  4,
			MeshCIDR:     "100.96.0.0/12",
			TargetMeshIP: "100.96.0.20",
		})
		if err != nil || !res.OK || res.Mode != "icmp" {
			t.Fatalf("expected icmp latency probe OK, got res=%+v err=%v", res, err)
		}
		if res.MinLatencyMS != 22 || res.AvgLatencyMS != 24 || res.MaxLatencyMS != 26 || res.JitterMS != 3 || res.SuccessCount != 3 || res.LossRate != 25 {
			t.Fatalf("unexpected latency stats: %+v", res)
		}
	})

	t.Run("rejects target routing outside CloudflareWARP", func(t *testing.T) {
		r := &Runner{
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				if name == "ip" && strings.Join(args, " ") == "-4 route get 100.96.0.20" {
					return "100.96.0.20 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n", nil
				}
				return "", nil
			},
			cfMeshLatencyProbeFunc: func(_ context.Context, _ string, _, _ int, _, _ time.Duration) ([]int64, []string) {
				t.Fatalf("probe must not execute when route does not go through CloudflareWARP")
				return nil, nil
			},
		}
		r.config.Store(&Config{StateDir: t.TempDir()})
		res, err := r.runProbeMeshLinkTask(context.Background(), model.ProbeMeshLinkTaskPayload{
			Mode:         "latency",
			MeshCIDR:     "100.96.0.0/12",
			TargetMeshIP: "100.96.0.20",
		})
		if err == nil || res.OK || !strings.Contains(res.Error, "非 CloudflareWARP") {
			t.Fatalf("expected non-WARP route rejected, got res=%+v err=%v", res, err)
		}
	})

	t.Run("parses ping fallback output cleanly and discards warmup seq=1", func(t *testing.T) {
		var gotArgs []string
		r := &Runner{
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				if name == "ping" {
					gotArgs = append([]string(nil), args...)
					return strings.Join([]string{
						"64 bytes from 100.96.0.20: icmp_seq=1 ttl=64 time=212.4 ms",
						"64 bytes from 100.96.0.20: icmp_seq=2 ttl=64 time=74.2 ms",
						"64 bytes from 100.96.0.20: icmp_seq=3 ttl=64 time=76.8 ms",
					}, "\n") + "\n", nil
				}
				return "", nil
			},
		}
		samples, err := r.pingCFMeshSamples(context.Background(), netip.MustParseAddr("100.96.0.20"), 2)
		if err != nil || len(samples) != 2 || samples[0] != 74 || samples[1] != 77 {
			t.Fatalf("unexpected ping fallback samples=%v err=%v", samples, err)
		}
		if !strings.Contains(strings.Join(gotArgs, " "), "-c 3") {
			t.Fatalf("expected ping to send samples+1 (3) packets for warmup, got args=%v", gotArgs)
		}
	})
}

func TestCFMeshInstallerClosesConnectionsPerRequest(t *testing.T) {
	t.Run("client disables keep-alives and closes unix connections against keep-alive server", func(t *testing.T) {
		client := cfMeshInstallerHTTPClient("/tmp/unused.sock", 5*time.Second)
		tr, ok := client.Transport.(*http.Transport)
		if !ok || !tr.DisableKeepAlives {
			t.Fatalf("expected cfMeshInstallerHTTPClient transport to set DisableKeepAlives=true, got %#v", client.Transport)
		}

		sockDir, err := os.MkdirTemp("/tmp", "ob-cfmesh-ka-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath := filepath.Join(sockDir, "i.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var openConns atomic.Int64
		var totalConns atomic.Int64
		srv := NewCFMeshInstallerServer(&Runner{}, 30*time.Second)
		httpServer := &http.Server{
			Handler: srv.Handler(),
			ConnState: func(_ net.Conn, state http.ConnState) {
				switch state {
				case http.StateNew:
					openConns.Add(1)
					totalConns.Add(1)
				case http.StateClosed, http.StateHijacked:
					openConns.Add(-1)
				}
			},
		}
		serveDone := make(chan error, 1)
		go func() {
			serveDone <- httpServer.Serve(ln)
		}()
		t.Cleanup(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = httpServer.Shutdown(shutCtx)
			cancel()
			<-serveDone
		})

		const probes = 30
		for i := 0; i < probes; i++ {
			ver, err := CheckCFMeshInstallerSocket(context.Background(), sockPath)
			if err != nil {
				t.Fatalf("probe %d failed: %v", i, err)
			}
			if ver.APIVersion != CFMeshInstallerAPIVersion {
				t.Fatalf("probe %d unexpected api_version %q", i, ver.APIVersion)
			}
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && openConns.Load() > 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if got := openConns.Load(); got != 0 {
			t.Fatalf("expected 0 open unix connections after %d probes, got %d (total=%d)", probes, got, totalConns.Load())
		}
		if got := totalConns.Load(); got != probes {
			t.Fatalf("expected %d total unix connections, got %d", probes, got)
		}
	})

	t.Run("installer server disables keep-alives even for legacy keep-alive clients", func(t *testing.T) {
		sockPath := startTestCFMeshInstaller(t, &Runner{})
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		for i := 0; i < 10; i++ {
			tr := &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", sockPath)
				},
			}
			legacyClient := &http.Client{Timeout: 5 * time.Second, Transport: tr}
			resp, err := legacyClient.Get("http://cf-mesh-installer/version")
			if err != nil {
				t.Fatalf("legacy request %d failed: %v", i, err)
			}
			_ = resp.Body.Close()
			tr.CloseIdleConnections()
			if !resp.Close {
				t.Fatalf("request %d: expected installer server to reply with Connection: close", i)
			}
		}
	})
}

func TestCFMeshMemoryTelemetryAndSystemdGuard(t *testing.T) {
	t.Run("parses RssAnon plus VmSwap from proc status", func(t *testing.T) {
		status := "Name:\twarp-svc\nVmRSS:\t  600000 kB\nRssAnon:\t  450000 kB\nRssFile:\t  150000 kB\nVmSwap:\t  120000 kB\n"
		mem, rss, swap := parseProcStatusMemory(status)
		if mem != (450000+120000)*1024 || rss != 600000*1024 || swap != 120000*1024 {
			t.Fatalf("unexpected memory parse: mem=%d rss=%d swap=%d", mem, rss, swap)
		}
		fallback := "Name:\twarp-svc\nVmRSS:\t  80000 kB\nVmSwap:\t  10000 kB\n"
		mem2, rss2, swap2 := parseProcStatusMemory(fallback)
		if mem2 != (80000+10000)*1024 || rss2 != 80000*1024 || swap2 != 10000*1024 {
			t.Fatalf("unexpected fallback parse: mem=%d rss=%d swap=%d", mem2, rss2, swap2)
		}
	})

	t.Run("applies, detects, and removes warp-svc systemd drop-in", func(t *testing.T) {
		rootDir := t.TempDir()
		root := true
		var reloads int
		var restarts int
		r := &Runner{
			cfMeshRootDir:      rootDir,
			cfMeshRootOverride: &root,
			cfMeshOSOverride:   "linux",
			cfMeshArchOverride: "amd64",
			cfMeshLookPath:     func(name string) bool { return name == "warp-cli" },
			cfMeshDialController: func(_ context.Context, _ string) error {
				return nil
			},
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
				switch cmd {
				case "systemctl daemon-reload":
					reloads++
					return "", nil
				case "systemctl restart warp-svc":
					restarts++
					return "", nil
				case "systemctl show -p MainPID --value warp-svc":
					return "4321\n", nil
				case "warp-cli --version":
					return "warp-cli 2026.9.3927.0", nil
				case "warp-cli --accept-tos registration show":
					return "Organization: obrdx\nDevice ID: dev-1\n", nil
				case "warp-cli --accept-tos status":
					return "Status update: Connected\n", nil
				case "warp-cli --accept-tos connect":
					return "Success", nil
				case "ip -4 route show":
					return "default via 198.51.100.1 dev eth0\nunreachable 100.96.0.0/12 metric 9999\n100.96.0.0/12 dev CloudflareWARP scope link\n", nil
				case "ip -4 -o addr show":
					return "3: CloudflareWARP inet 100.96.0.10/32 scope global CloudflareWARP\n", nil
				case "ip -4 route show default":
					return "default via 198.51.100.1 dev eth0\n", nil
				case "ip -4 route get 8.8.8.8":
					return "8.8.8.8 via 198.51.100.1 dev eth0 src 198.51.100.10\n", nil
				case "ip -4 route get 100.96.0.1":
					return "100.96.0.1 dev CloudflareWARP src 100.96.0.10\n", nil
				default:
					return "", nil
				}
			},
		}
		r.hostInfo = hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "12", ServiceManager: "systemd"}}
		r.config.Store(&Config{StateDir: t.TempDir()})
		_ = r.saveCFMeshLocalState(cfMeshLocalState{NetworkID: 1, Organization: "obrdx", CFNodeID: "node-1", MeshCIDR: "100.96.0.0/12"})

		// Prepare fake /proc/4321/status under cfMeshRootDir.
		procPath := filepath.Join(rootDir, "proc", "4321", "status")
		if err := os.MkdirAll(filepath.Dir(procPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(procPath, []byte("Name:\twarp-svc\nVmRSS:\t  90000 kB\nRssAnon:\t  70000 kB\nVmSwap:\t  5000 kB\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		res, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
			OperationID:       "op-guard-1",
			Action:            model.CFMeshActionConfigureMemoryGuard,
			Organization:      "obrdx",
			MeshCIDR:          "100.96.0.0/12",
			WarpMemoryLimitMB: 384,
		})
		if err != nil || !res.OK {
			t.Fatalf("expected configure_memory_guard success, got res=%+v err=%v", res, err)
		}
		if res.WarpMemoryLimitMB != 384 {
			t.Fatalf("expected WarpMemoryLimitMB=384, got %d", res.WarpMemoryLimitMB)
		}
		if res.WarpMemoryBytes != (70000+5000)*1024 || res.WarpSwapBytes != 5000*1024 {
			t.Fatalf("unexpected memory telemetry: %+v", res)
		}
		if reloads != 1 || restarts != 1 {
			t.Fatalf("expected 1 daemon-reload and 1 restart, got reloads=%d restarts=%d", reloads, restarts)
		}
		rawDropIn, err := os.ReadFile(filepath.Join(rootDir, strings.TrimPrefix(cfMeshMemoryGuardPath, "/")))
		if err != nil {
			t.Fatalf("expected drop-in file created: %v", err)
		}
		if !strings.Contains(string(rawDropIn), "MemoryMax=384M") || !strings.Contains(string(rawDropIn), "MemoryHigh=307M") || !strings.Contains(string(rawDropIn), "MemorySwapMax=64M") || !strings.Contains(string(rawDropIn), "OOMPolicy=kill") || !strings.Contains(string(rawDropIn), "Restart=always") {
			t.Fatalf("unexpected drop-in content:\n%s", string(rawDropIn))
		}

		// Disable memory guard (0) removes drop-in and reloads systemd.
		res2, err2 := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
			OperationID:       "op-guard-2",
			Action:            model.CFMeshActionConfigureMemoryGuard,
			Organization:      "obrdx",
			MeshCIDR:          "100.96.0.0/12",
			WarpMemoryLimitMB: 0,
		})
		if err2 != nil || !res2.OK || res2.WarpMemoryLimitMB != 0 {
			t.Fatalf("expected disable memory guard success, got res=%+v err=%v", res2, err2)
		}
		if _, statErr := os.Stat(filepath.Join(rootDir, strings.TrimPrefix(cfMeshMemoryGuardPath, "/"))); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected drop-in removed when limit=0, statErr=%v", statErr)
		}
	})
}

func TestCFMeshChannelSwitchAndUpgradeFlow(t *testing.T) {
	t.Run("switches APT channel stable -> beta -> stable via isolated installer", func(t *testing.T) {
		rootDir := t.TempDir()
		root := true
		currentVersion := "2026.9.3927.0"
		var installedSpecs []string
		var restarted bool

		installerRunner := &Runner{
			cfMeshRootDir:           rootDir,
			cfMeshRootOverride:      &root,
			cfMeshOSOverride:        "linux",
			cfMeshArchOverride:      "amd64",
			cfMeshCodenameOverride:  "bookworm",
			cfMeshLookPath:          func(name string) bool { return name == "gpg" || name == "apt-get" || name == "warp-cli" },
			cfMeshFileExists:        func(p string) bool { return p == "/etc/ssl/certs/ca-certificates.crt" },
			cfMeshFetchURL:          func(_ context.Context, _ string, _ int64) ([]byte, error) { return []byte("fake-key"), nil },
			cfMeshVerifyAptReadable: func(_ context.Context, _ string) error { return nil },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
				switch {
				case strings.HasPrefix(cmd, "gpg --yes --dearmor -o "):
					_ = mockGPGDearmorWrite0600(args)
					return "", nil
				case cmd == "dpkg-query -W -f=${Status}\n cloudflare-mesh":
					return "install ok installed\n", nil
				case cmd == "apt-cache policy cloudflare-mesh":
					rawSources, _ := os.ReadFile(filepath.Join(rootDir, strings.TrimPrefix(cfMeshAPTSourcesPath, "/")))
					if strings.Contains(string(rawSources), " beta") {
						return "cloudflare-mesh:\n  Installed: 2026.9.3927.0\n  Candidate: 2026.10.2792.1\n  Version table:\n     2026.10.2792.1 500\n        500 https://pkg.cloudflareclient.com bookworm/beta amd64 Packages\n *** 2026.9.3927.0 100\n        100 /var/lib/dpkg/status\n", nil
					}
					return "cloudflare-mesh:\n  Installed: 2026.10.2792.1\n  Candidate: 2026.10.2792.1\n  Version table:\n *** 2026.10.2792.1 100\n        100 /var/lib/dpkg/status\n     2026.9.3927.0 500\n        500 https://pkg.cloudflareclient.com bookworm/main amd64 Packages\n", nil
				case strings.HasPrefix(cmd, "apt-get install -y -qq --allow-downgrades "):
					spec := args[len(args)-1]
					installedSpecs = append(installedSpecs, spec)
					if idx := strings.IndexByte(spec, '='); idx > 0 {
						currentVersion = spec[idx+1:]
					}
					return "", nil
				case cmd == "warp-cli --version":
					return "warp-cli " + currentVersion, nil
				case cmd == "systemctl cat warp-svc":
					return "[Unit]\n", nil
				default:
					return "", nil
				}
			},
		}
		installerRunner.hostInfo = hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "12", ServiceManager: "systemd"}}
		sockPath := startTestCFMeshInstaller(t, installerRunner)

		// Reject unsupported channel ("nightly") with HTTP 400.
		client := cfMeshInstallerHTTPClient(sockPath, 5*time.Second)
		badReq, _ := http.NewRequest(http.MethodPost, "http://cf-mesh-installer/ensure-cf-mesh-client", bytes.NewReader([]byte(`{"channel":"nightly","upgrade":true}`)))
		badResp, err := client.Do(badReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400 for unsupported channel, got %d", badResp.StatusCode)
		}

		resident := &Runner{
			cfMeshRootDir:             rootDir,
			cfMeshInstallerSocketPath: sockPath,
			cfMeshRootOverride:        &root,
			cfMeshOSOverride:          "linux",
			cfMeshArchOverride:        "amd64",
			cfMeshLookPath:            func(name string) bool { return name == "warp-cli" },
			cfMeshDialController:      func(_ context.Context, _ string) error { return nil },
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
				switch cmd {
				case "warp-cli --version":
					return "warp-cli " + currentVersion, nil
				case "systemctl cat warp-svc":
					return "[Unit]\n", nil
				case "systemctl restart warp-svc":
					restarted = true
					return "", nil
				case "warp-cli --accept-tos registration show":
					return "Organization: obrdx\nDevice ID: dev-1\n", nil
				case "warp-cli --accept-tos status":
					return "Status update: Connected\n", nil
				case "warp-cli --accept-tos connect":
					return "Success", nil
				case "ip -4 route show":
					return "default via 198.51.100.1 dev eth0\nunreachable 100.96.0.0/12 metric 9999\n100.96.0.0/12 dev CloudflareWARP scope link\n", nil
				case "ip -4 -o addr show":
					return "3: CloudflareWARP inet 100.96.0.10/32 scope global CloudflareWARP\n", nil
				case "ip -4 route show default":
					return "default via 198.51.100.1 dev eth0\n", nil
				case "ip -4 route get 8.8.8.8":
					return "8.8.8.8 via 198.51.100.1 dev eth0 src 198.51.100.10\n", nil
				case "ip -4 route get 100.96.0.1":
					return "100.96.0.1 dev CloudflareWARP src 100.96.0.10\n", nil
				default:
					return "", nil
				}
			},
		}
		resident.hostInfo = hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "12", ServiceManager: "systemd"}}
		resident.config.Store(&Config{StateDir: t.TempDir()})
		_ = resident.saveCFMeshLocalState(cfMeshLocalState{NetworkID: 1, Organization: "obrdx", CFNodeID: "node-1", MeshCIDR: "100.96.0.0/12"})

		// 1. Upgrade to official beta + apply 384 MiB memory guard.
		resBeta, err := resident.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
			OperationID:       "op-upg-beta",
			Action:            model.CFMeshActionUpgradeClient,
			Organization:      "obrdx",
			MeshCIDR:          "100.96.0.0/12",
			ClientChannel:     model.CFMeshChannelBeta,
			ApplyMemoryGuard:  true,
			WarpMemoryLimitMB: 384,
		})
		if err != nil || !resBeta.OK {
			t.Fatalf("expected beta upgrade success, got res=%+v err=%v", resBeta, err)
		}
		if resBeta.ClientVersion != "2026.10.2792.1" || resBeta.ClientChannel != model.CFMeshChannelBeta || resBeta.WarpMemoryLimitMB != 384 || !restarted {
			t.Fatalf("unexpected beta upgrade result: %+v restarted=%v", resBeta, restarted)
		}

		// 2. Switch back to stable (downgrade from beta 2026.10.2792.1 to main 2026.9.3927.0).
		resStable, err := resident.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
			OperationID:   "op-upg-stable",
			Action:        model.CFMeshActionUpgradeClient,
			Organization:  "obrdx",
			MeshCIDR:      "100.96.0.0/12",
			ClientChannel: model.CFMeshChannelStable,
		})
		if err != nil || !resStable.OK {
			t.Fatalf("expected stable switch success, got res=%+v err=%v", resStable, err)
		}
		if resStable.ClientVersion != "2026.9.3927.0" || resStable.ClientChannel != model.CFMeshChannelStable {
			t.Fatalf("unexpected stable switch result: %+v", resStable)
		}
		if len(installedSpecs) != 2 || installedSpecs[0] != "cloudflare-mesh=2026.10.2792.1" || installedSpecs[1] != "cloudflare-mesh=2026.9.3927.0" {
			t.Fatalf("unexpected apt install specs: %v", installedSpecs)
		}
	})

	t.Run("switches RPM channel to beta via dnf distro-sync", func(t *testing.T) {
		rootDir := t.TempDir()
		root := true
		var fetchedURL string
		var distroSynced bool
		r := &Runner{
			cfMeshRootDir:      rootDir,
			cfMeshRootOverride: &root,
			cfMeshOSOverride:   "linux",
			cfMeshArchOverride: "amd64",
			cfMeshLookPath:     func(name string) bool { return name == "dnf" || name == "warp-cli" },
			cfMeshFileExists:   func(p string) bool { return p == "/etc/pki/tls/certs/ca-bundle.crt" },
			cfMeshFetchURL: func(_ context.Context, rawURL string, _ int64) ([]byte, error) {
				fetchedURL = rawURL
				return []byte("[cloudflare-warp-beta]\nbaseurl=https://pkg.cloudflareclient.com/rpm-beta/$releasever\n"), nil
			},
			cfMeshExec: func(_ context.Context, name string, args ...string) (string, error) {
				cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
				switch cmd {
				case "rpm -q cloudflare-mesh":
					return "cloudflare-mesh-2026.9.3927.0-1.x86_64", nil
				case "dnf distro-sync -y --refresh cloudflare-mesh":
					distroSynced = true
					return "", nil
				case "warp-cli --version":
					return "warp-cli 2026.10.2792.1", nil
				case "systemctl cat warp-svc":
					return "[Unit]\n", nil
				default:
					return "", nil
				}
			},
		}
		r.hostInfo = hostStaticInfo{Distro: distroInfo{ID: "rocky", Version: "9.4", ServiceManager: "systemd"}}
		resp := r.ensureCFMeshClientLocally(context.Background(), CFMeshInstallerEnsureRequest{
			Channel: model.CFMeshChannelBeta,
			Upgrade: true,
		})
		if !resp.OK || !distroSynced || fetchedURL != cfMeshRPMBetaRepoURL || resp.ClientChannel != model.CFMeshChannelBeta || resp.PackageName != "cloudflare-mesh" {
			t.Fatalf("unexpected RPM beta upgrade result: resp=%+v fetchedURL=%q distroSynced=%v", resp, fetchedURL, distroSynced)
		}
	})
}
