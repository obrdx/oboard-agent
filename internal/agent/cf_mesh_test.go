package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
	r.config.Store(&Config{StateDir: t.TempDir()})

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
