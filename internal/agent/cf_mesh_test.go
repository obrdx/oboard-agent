package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
			case cmd == "ip -4 route get 1.1.1.1":
				if hijackDefault {
					return "1.1.1.1 dev CloudflareWARP table 65743 src 100.96.12.34 uid 0\n", nil
				}
				return "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n", nil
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

func TestCFMeshAptInstallAutoFixesMissingDeps(t *testing.T) {
	root := true
	hasGPG := false
	hasCACerts := false
	hasWarpCLI := false
	var commands []string
	rootDir := t.TempDir()

	r := &Runner{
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
				// Must happen BEFORE Cloudflare APT repo is written.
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
				return "", nil
			case cmd == "apt-get install -y -qq cloudflare-warp":
				hasWarpCLI = true
				return "", nil
			case cmd == "warp-cli --version":
				return "warp-cli 2026.5.10", nil
			case cmd == "systemctl cat warp-svc":
				return "[Unit]\nDescription=Cloudflare Zero Trust Client Daemon\n", nil
			case cmd == "ip -4 route show":
				return "default via 203.0.113.1 dev eth0\n", nil
			default:
				return "", nil
			}
		},
	}
	r.config.Store(&Config{StateDir: t.TempDir()})

	res, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
		Action:       model.CFMeshActionInstall,
		Organization: "obrdx-mesh",
		MeshCIDR:     "100.96.0.0/12",
	})
	if err != nil || !res.OK || !res.Installed || res.PackageName != "cloudflare-warp" {
		t.Fatalf("expected apt install with dep auto-fix to succeed, got res=%+v err=%v", res, err)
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

	r := &Runner{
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
			if cmd == "ip -4 route show" {
				return "default via 203.0.113.1 dev eth0\n", nil
			}
			return "", nil
		},
	}
	r.config.Store(&Config{StateDir: t.TempDir()})

	res, err := r.runCFMeshManageTask(context.Background(), model.CFMeshManageTaskPayload{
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
					case "ip -4 route get 1.1.1.1":
						if connected && tc.hijackPublicV4 {
							return "1.1.1.1 dev CloudflareWARP table 65743 src 100.96.12.34 uid 0\n", nil
						}
						return "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n", nil
					case "ip -4 route get 198.51.100.5":
						if connected && tc.hijackCtrlV4 {
							return "198.51.100.5 dev CloudflareWARP table 65743 src 100.96.12.34 uid 0\n", nil
						}
						return "198.51.100.5 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n", nil
					case "ip -6 route get 2606:4700:4700::1111":
						if connected && tc.hijackPublicV6 {
							return "2606:4700:4700::1111 dev CloudflareWARP table 65743 src fd01::1 uid 0\n", nil
						}
						return "2606:4700:4700::1111 via fe80::1 dev eth0 src 2001:db8::10 uid 0\n", nil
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
		r := &Runner{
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
				case cmd == "ip -4 route show":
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
		if err != nil || !res.OK || installedPkg != "cloudflare-mesh" || res.PackageName != "cloudflare-mesh" {
			t.Fatalf("expected cloudflare-mesh installed, got pkg=%q res=%+v err=%v", installedPkg, res, err)
		}
	})

	t.Run("rhel prefers cloudflare-mesh when dnf info provides it", func(t *testing.T) {
		root := true
		hasWarpCLI := false
		installedPkg := ""
		r := &Runner{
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
				case cmd == "ip -4 route show":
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
		if err != nil || !res.OK || installedPkg != "cloudflare-mesh" || res.PackageName != "cloudflare-mesh" {
			t.Fatalf("expected cloudflare-mesh installed on rocky, got pkg=%q res=%+v err=%v", installedPkg, res, err)
		}
	})

	t.Run("existing installed warp-cli is preserved without uninstall or replacement", func(t *testing.T) {
		root := true
		r := &Runner{
			hostInfo:           hostStaticInfo{Distro: distroInfo{ID: "debian", Version: "13", ServiceManager: "systemd"}},
			cfMeshOSOverride:   "linux",
			cfMeshArchOverride: "amd64",
			cfMeshRootOverride: &root,
			cfMeshLookPath:     func(name string) bool { return name == "warp-cli" || name == "apt-get" },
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
