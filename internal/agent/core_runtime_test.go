package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OboardProject/oboard-agent/internal/model"
)

// fakeCoreKernel stands in for a running oboard-sb. It reports the operational
// digest of the configuration it loaded at its last boot, exactly like the real
// kernel, so a stale process is simply one that has not booted again.
//
// Agent always persists a traffic checkpoint through GET /traffic/snapshot
// immediately before it restarts the core, so the stub uses that call as its
// restart signal. It only acts on it once the test has armed a restart, which
// stands for a service manager that really replaces the process; without that,
// the stub keeps serving its old configuration no matter who calls it.
type fakeCoreKernel struct {
	runtimeSecurityMode string
	mu                  sync.Mutex
	configPath          string
	loadedDigest        string
	generation          uint64
	boots               int
	restartArmed        bool
	runtimeSupported    bool
	policyPushes        int
	client              *http.Client
	// loadedBuild is the executable this process was started from. It only
	// changes on boot, the same way a replaced binary only takes effect on the
	// next restart. An empty value stands for a kernel that predates
	// coreRuntimeBuildIdentityCapability.
	loadedBuild  string
	installBuild string
	// pinnedDigest keeps the reported digest fixed across boots, which stands
	// for a kernel whose normalization rule differs from the Agent's.
	pinnedDigest bool
	// authorizationRevisions records every lease revision pushed through
	// POST /authorization/config, in arrival order.
	authorizationRevisions []int64
	// authorizationControl makes the running kernel advertise
	// authorization_control_v1 (wrapped body + status read-back).
	authorizationControl  bool
	authorizationSequence int64
	authorizationDigest   string
	authorizationDenied   []string
	runtimeUsers          bool
	usersRevision         int64
	usersDigest           string
	usersBootID           string
	// pid is the process id /runtime/status reports; zero means 4242.
	pid         int
	clockPushes int
	// startingReads is how many more /runtime/status reads answer the
	// kernel's 503 starting response before it reports the loaded config.
	startingReads int
}

func (k *fakeCoreKernel) deniedKeys() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.authorizationDenied...)
}

// installedUsersRevision is what the kernel currently has, which is how a test
// can tell an install that never reached it from one that did.
func (k *fakeCoreKernel) installedUsersRevision() int64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.usersRevision
}

func (k *fakeCoreKernel) pushedAuthorizationRevisions() []int64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]int64(nil), k.authorizationRevisions...)
}

func newFakeCoreKernel(t *testing.T, configPath string, runtimeSupported bool) *fakeCoreKernel {
	t.Helper()
	// Unix socket paths are short-bounded, so the socket lives outside the
	// (long) per-test temporary directory.
	socketFile, err := os.CreateTemp(os.TempDir(), "oboard-core-*.sock")
	if err != nil {
		t.Fatal(err)
	}
	socket := socketFile.Name()
	_ = socketFile.Close()
	_ = os.Remove(socket)
	t.Cleanup(func() { _ = os.Remove(socket) })
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	kernel := &fakeCoreKernel{configPath: configPath, runtimeSupported: runtimeSupported, client: unixHTTPClient(socket)}
	kernel.boot()
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		capabilities := []string{"traffic_ledger"}
		if kernel.runtimeSupported {
			capabilities = append(capabilities, coreRuntimeDigestCapability)
		}
		kernel.mu.Lock()
		build := kernel.loadedBuild
		if kernel.authorizationControl {
			capabilities = append(capabilities, kernelCapabilityAuthorizationControl)
		}
		if kernel.runtimeUsers {
			capabilities = append(capabilities, kernelCapabilityRuntimeUsers)
		}
		kernel.mu.Unlock()
		payload := map[string]any{"name": "oboard-sb", "capabilities": capabilities}
		if build != "" {
			payload["version"] = "0.0.1"
			payload["build"] = build
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	mux.HandleFunc("/runtime/status", func(w http.ResponseWriter, _ *http.Request) {
		if !kernel.runtimeSupported {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		kernel.mu.Lock()
		defer kernel.mu.Unlock()
		if kernel.startingReads > 0 {
			kernel.startingReads--
			payload := map[string]any{"state": "starting", "pid": kernel.reportedPID()}
			if kernel.runtimeSecurityMode != "" {
				payload["runtime_security"] = map[string]any{"mode": kernel.runtimeSecurityMode, "supported": true}
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(payload)
			return
		}
		payload := map[string]any{
			"state":                     "running",
			"operational_config_sha256": kernel.loadedDigest,
			"started_at":                "2026-09-02T00:00:00Z",
			"pid":                       kernel.reportedPID(),
			"generation":                kernel.generation,
		}
		if kernel.runtimeSecurityMode != "" {
			payload["runtime_security"] = map[string]any{"mode": kernel.runtimeSecurityMode, "supported": true, "no_new_privileges": kernel.runtimeSecurityMode == "enhanced", "dumpable": kernel.runtimeSecurityMode != "enhanced", "core_dumps_disabled": kernel.runtimeSecurityMode == "enhanced"}
		}
		if kernel.loadedBuild != "" {
			payload["version"] = "0.0.1"
			payload["build"] = kernel.loadedBuild
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	mux.HandleFunc("/clock/config", func(w http.ResponseWriter, _ *http.Request) {
		kernel.mu.Lock()
		kernel.clockPushes++
		kernel.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/traffic/snapshot", func(w http.ResponseWriter, _ *http.Request) {
		kernel.bootIfArmed()
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
	})
	mux.HandleFunc("/traffic/policy", func(w http.ResponseWriter, _ *http.Request) {
		kernel.mu.Lock()
		kernel.policyPushes++
		kernel.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("/authorization/config", func(w http.ResponseWriter, r *http.Request) {
		// Accept both the bare lease (lease-only kernels) and the wrapped
		// {lease, deny} body (authorization_control_v1 kernels).
		var body struct {
			Revision int64 `json:"revision"`
			Sequence int64 `json:"sequence"`
			Digest   string
			Lease    *struct {
				Revision int64  `json:"revision"`
				Sequence int64  `json:"sequence"`
				Digest   string `json:"digest"`
			} `json:"lease"`
			Deny []string `json:"deny"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		revision, sequence, digest := body.Revision, body.Sequence, body.Digest
		if body.Lease != nil {
			revision, sequence, digest = body.Lease.Revision, body.Lease.Sequence, body.Lease.Digest
		}
		kernel.mu.Lock()
		kernel.authorizationRevisions = append(kernel.authorizationRevisions, revision)
		kernel.authorizationSequence = sequence
		kernel.authorizationDigest = digest
		kernel.authorizationDenied = append([]string(nil), body.Deny...)
		kernel.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("/authorization/status", func(w http.ResponseWriter, r *http.Request) {
		kernel.mu.Lock()
		defer kernel.mu.Unlock()
		revision := int64(0)
		if len(kernel.authorizationRevisions) > 0 {
			revision = kernel.authorizationRevisions[len(kernel.authorizationRevisions)-1]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revision": revision, "sequence": kernel.authorizationSequence, "digest": kernel.authorizationDigest, "boot_id": "kernel-boot", "denied_count": len(kernel.authorizationDenied)})
	})
	mux.HandleFunc("/users/install", func(w http.ResponseWriter, r *http.Request) {
		var req model.UsersInstallRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		kernel.mu.Lock()
		kernel.usersRevision = req.UsersRevision
		kernel.usersDigest = req.UsersDigest
		kernel.usersBootID = "users-boot"
		kernel.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": map[string]any{"users_revision": req.UsersRevision, "users_digest": req.UsersDigest, "boot_id": "users-boot"}})
	})
	mux.HandleFunc("/users/status", func(w http.ResponseWriter, r *http.Request) {
		kernel.mu.Lock()
		defer kernel.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"users_revision": kernel.usersRevision, "users_digest": kernel.usersDigest, "boot_id": kernel.usersBootID})
	})
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return kernel
}

// armRestart makes the next Agent-initiated core restart actually replace the
// running configuration, the way a service manager would.
func (k *fakeCoreKernel) armRestart() {
	k.mu.Lock()
	k.restartArmed = true
	k.mu.Unlock()
}

func (k *fakeCoreKernel) bootIfArmed() {
	k.mu.Lock()
	armed := k.restartArmed
	k.restartArmed = false
	k.mu.Unlock()
	if armed {
		k.boot()
	}
}

// boot reloads the configuration from disk and adopts the installed build, the
// way a restarted kernel does.
func (k *fakeCoreKernel) boot() {
	raw, err := os.ReadFile(k.configPath)
	if err != nil {
		return
	}
	k.mu.Lock()
	if k.pinnedDigest {
		if k.installBuild != "" {
			k.loadedBuild = k.installBuild
		}
		k.generation++
		k.boots++
		k.mu.Unlock()
		return
	}
	k.mu.Unlock()
	digest, err := operationalCoreConfigDigest(raw)
	if err != nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.loadedDigest = digest
	if k.installBuild != "" {
		k.loadedBuild = k.installBuild
	}
	k.generation++
	k.boots++
}

// reportBuild makes the kernel identify itself the way a build that supports
// coreRuntimeBuildIdentityCapability does.
func (k *fakeCoreKernel) reportBuild(running string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.loadedBuild = running
	k.installBuild = running
}

// stageBuild is the state an upgrade leaves behind: a new executable on disk
// that the still-running process has not been restarted onto.
func (k *fakeCoreKernel) stageBuild(installed string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.installBuild = installed
}

// reportDigest pins the digest the running process reports, standing for a
// kernel that computes the operational digest with its own normalization rule.
func (k *fakeCoreKernel) reportDigest(digest string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.loadedDigest = digest
	k.pinnedDigest = true
}

func (k *fakeCoreKernel) reportedPID() int {
	if k.pid == 0 {
		return 4242
	}
	return k.pid
}

// respawn stands for a service manager replacing the process between two
// watchdog checks: same configuration, new process.
func (k *fakeCoreKernel) respawn(pid int) {
	k.mu.Lock()
	k.pid = pid
	k.mu.Unlock()
	k.boot()
}

func (k *fakeCoreKernel) clockPushCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.clockPushes
}

func (k *fakeCoreKernel) digest() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.loadedDigest
}

func (k *fakeCoreKernel) bootCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.boots
}

func (k *fakeCoreKernel) pushCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.policyPushes
}

const (
	coreConfigA          = `{"log":{"level":"warn"},"inbounds":[{"tag":"in-a","type":"socks","listen":"127.0.0.1","listen_port":11111}],"_oboard":{"rate_limits":{"users":{"alice":{"user_id":7,"lease_bytes":100}}}}}`
	coreConfigB          = `{"log":{"level":"warn"},"inbounds":[{"tag":"in-b","type":"socks","listen":"127.0.0.1","listen_port":22222}],"_oboard":{"rate_limits":{"users":{"alice":{"user_id":7,"lease_bytes":100}}}}}`
	coreConfigBRateLimit = `{"log":{"level":"warn"},"inbounds":[{"tag":"in-b","type":"socks","listen":"127.0.0.1","listen_port":22222}],"_oboard":{"rate_limits":{"users":{"alice":{"user_id":7,"lease_bytes":500}}}}}`
)

func newRuntimeTestRunner(t *testing.T, dir string, kernel *fakeCoreKernel) *Runner {
	t.Helper()
	return newRuntimeTestRunnerWithCore(t, dir, kernel, filepath.Join(dir, "missing-sb"))
}

func newRuntimeTestRunnerWithCore(t *testing.T, dir string, kernel *fakeCoreKernel, coreBinary string) *Runner {
	t.Helper()
	r := New(Config{StateDir: dir, CoreBinary: coreBinary, ReloadCommand: "none", RestartCommand: "none", ResourceProfile: "large"})
	r.coreClient = kernel.client
	return r
}

// writeFakeCoreBinary installs an executable that answers -version the way
// oboard-sb does. Rewriting it stands for a release replacing the file, which
// never touches a process that is already running.
func writeFakeCoreBinary(t *testing.T, dir, build string) string {
	t.Helper()
	return writeFakeCoreBinaryWithDigest(t, dir, build, "")
}

// writeFakeCoreBinaryWithDigest also teaches the fake kernel the
// -operational-digest verb. A non-empty digest is printed verbatim for the
// configuration file the caller passes, which stands for a kernel that owns
// its own normalization rule; an empty digest keeps the verb unsupported.
func writeFakeCoreBinaryWithDigest(t *testing.T, dir, build, digest string) string {
	t.Helper()
	path := filepath.Join(dir, "oboard-sb")
	var script string
	if digest == "" {
		script = "#!/bin/sh\ncat <<'OBOARDEOF'\n" +
			`{"name":"oboard-sb","version":"0.0.1","build":"` + build + `","commit":""}` +
			"\nOBOARDEOF\n"
	} else {
		// The digest is embedded as a single-quoted literal; hex digits need no
		// shell escaping. -check still validates, and unknown verbs exit 2 the
		// way a kernel that predates them does.
		script = "#!/bin/sh\n" +
			"case \"$1\" in\n" +
			"  -version) cat <<'OBOARDEOF'\n" +
			`{"name":"oboard-sb","version":"0.0.1","build":"` + build + `","commit":""}` + "\nOBOARDEOF\n" +
			"  ;;\n" +
			"  -operational-digest) echo '" + digest + "' ;;\n" +
			"  -check) exit 0 ;;\n" +
			"  *) exit 2 ;;\n" +
			"esac\n"
	}
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil { // #nosec G306 -- test fixture must be executable
		t.Fatal(err)
	}
	// A replaced binary always looks newer; make that explicit so the identity
	// cache cannot serve a stale fingerprint within the same clock second.
	stamp := time.Now().Add(time.Duration(len(build)) * time.Second)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeCoreConfig persists a configuration in the canonical form Agent itself
// writes, so a manual edit is byte-comparable with a deployment of the same
// configuration.
func writeCoreConfig(t *testing.T, dir, config string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "sing-box.json"), []byte(resolvedCoreConfig(t, config)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func resolvedCoreConfig(t *testing.T, config string) string {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(config), &value); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func mustOperationalDigest(t *testing.T, config string) string {
	t.Helper()
	digest, err := operationalCoreConfigDigest([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestOperationalDigestIgnoresRuntimePolicyAndFormatting(t *testing.T) {
	compact := `{"log":{"level":"warn"},"_oboard":{"rate_limits":{"users":{"alice":{"user_id":7}}}}}`
	reordered := "{\n  \"_oboard\" : { \"rate_limits\": {\"users\": {\"alice\": {\"user_id\": 99}}} },\n  \"log\": {\"level\": \"warn\"}\n}"
	if mustOperationalDigest(t, compact) != mustOperationalDigest(t, reordered) {
		t.Fatal("runtime policy or formatting changed the operational digest")
	}
	if mustOperationalDigest(t, `{"log":{"level":"error"},"_oboard":{"rate_limits":{}}}`) == mustOperationalDigest(t, compact) {
		t.Fatal("an operational change did not change the digest")
	}
}

// A kernel that is still serving an older configuration must be restarted even
// though the file on disk already matches the desired configuration.
func TestApplyCoreConfigRestartsStaleKernelDespiteMatchingFile(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigA)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	// The file was replaced out of band; the running process kept A.
	writeCoreConfig(t, dir, coreConfigB)
	kernel.armRestart()
	r := newRuntimeTestRunner(t, dir, kernel)

	result, err := r.applyCoreConfigTask(60, model.ApplyCoreConfigTaskPayload{Config: coreConfigB})
	if err != nil {
		t.Fatal(err)
	}
	if result["reload_strategy"] != "runtime_drift_restart" {
		t.Fatalf("stale kernel was not recovered: %#v", result)
	}
	if result["runtime_drift"] != true || result["runtime_verified"] != true {
		t.Fatalf("runtime drift was not reported: %#v", result)
	}
	if kernel.digest() != mustOperationalDigest(t, coreConfigB) {
		t.Fatalf("kernel did not converge: loaded=%s", kernel.digest())
	}
}

// A kernel that cannot be brought back to the desired configuration must fail
// the task instead of reporting a converged deployment.
func TestApplyCoreConfigFailsWhenRestartDoesNotClearDrift(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigA)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	writeCoreConfig(t, dir, coreConfigB)
	r := newRuntimeTestRunner(t, dir, kernel)

	result, err := r.applyCoreConfigTask(66, model.ApplyCoreConfigTaskPayload{Config: coreConfigB})
	if err == nil {
		t.Fatalf("unrecovered drift was reported as success: %#v", result)
	}
	if result["reload_strategy"] != "runtime_drift_restart_failed" {
		t.Fatalf("unexpected failure strategy: %#v", result)
	}
}

func TestApplyCoreConfigUnchangedWhenRuntimeAlreadyMatches(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigB)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	r := newRuntimeTestRunner(t, dir, kernel)
	boots := kernel.bootCount()

	result, err := r.applyCoreConfigTask(61, model.ApplyCoreConfigTaskPayload{Config: coreConfigB})
	if err != nil {
		t.Fatal(err)
	}
	if result["reload_strategy"] != "unchanged" {
		t.Fatalf("converged kernel was restarted: %#v", result)
	}
	if result["runtime_verified"] != true || result["runtime_drift"] != false {
		t.Fatalf("runtime verification was not recorded: %#v", result)
	}
	if kernel.bootCount() != boots {
		t.Fatalf("kernel restarted %d time(s) for an unchanged config", kernel.bootCount()-boots)
	}
}

func TestApplyCoreConfigRuntimePolicyOnlyKeepsKernelRunning(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigB)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	r := newRuntimeTestRunner(t, dir, kernel)
	boots := kernel.bootCount()

	result, err := r.applyCoreConfigTask(62, model.ApplyCoreConfigTaskPayload{Config: coreConfigBRateLimit})
	if err != nil {
		t.Fatal(err)
	}
	if result["reload_strategy"] != "runtime_policy_only" || result["connection_draining"] != false {
		t.Fatalf("rate limit update did not stay hot: %#v", result)
	}
	if kernel.bootCount() != boots {
		t.Fatalf("rate limit update restarted the kernel %d time(s)", kernel.bootCount()-boots)
	}
	if kernel.pushCount() == 0 {
		t.Fatal("runtime policy was never pushed to the kernel")
	}
}

// A lease-only change rides the runtime_policy_only branch because the
// operational digest does not contain grants. The live kernel must still
// receive the new lease: a revoke that only reaches the disk waits for the
// next traffic cycle or a restart, which is exactly the window a revoke must
// not have.
func TestApplyCoreConfigRuntimePolicyOnlyPushesAuthorizationToKernel(t *testing.T) {
	dir := t.TempDir()
	core := writeFakeCoreBinaryWithCapabilities(t, dir, "build-auth", []string{"authorization_lease_v1", coreRuntimeDigestCapability})
	issued := time.Now().UTC()
	granted := issued.Add(4 * time.Minute).Format(time.RFC3339Nano)
	base := `{"log":{"level":"warn"},"inbounds":[{"tag":"in-b","type":"socks","listen":"127.0.0.1","listen_port":22222}],"_oboard":{"rate_limits":{"users":{"alice":{"user_id":7,"authorization_key":"k-alice","lease_bytes":100}}},"authorization":{"revision":%d,"issued_at":%q,"grants":%s}}}`
	granting := fmt.Sprintf(base, 1, issued.Format(time.RFC3339Nano), `{"k-alice":"`+granted+`"}`)
	revoking := fmt.Sprintf(base, 2, issued.Add(time.Second).Format(time.RFC3339Nano), `{}`)
	writeCoreConfig(t, dir, granting)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	r := newRuntimeTestRunnerWithCore(t, dir, kernel, core)
	boots := kernel.bootCount()

	result, err := r.applyCoreConfigTask(70, model.ApplyCoreConfigTaskPayload{Config: revoking})
	if err != nil {
		t.Fatal(err)
	}
	if result["reload_strategy"] != "runtime_policy_only" {
		t.Fatalf("lease-only change did not stay hot: %#v", result)
	}
	if kernel.bootCount() != boots {
		t.Fatalf("lease-only change restarted the kernel %d time(s)", kernel.bootCount()-boots)
	}
	revisions := kernel.pushedAuthorizationRevisions()
	if len(revisions) == 0 || revisions[len(revisions)-1] != 2 {
		t.Fatalf("revoking lease never reached the running kernel: pushed=%v", revisions)
	}
}

// writeFakeCoreBinaryWithCapabilities installs a kernel stub whose -version
// output advertises the given capabilities.
func writeFakeCoreBinaryWithCapabilities(t *testing.T, dir, build string, capabilities []string) string {
	t.Helper()
	encoded, err := json.Marshal(capabilities)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oboard-sb")
	script := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"  -version) cat <<'OBOARDEOF'\n" +
		`{"name":"oboard-sb","version":"0.0.1","build":"` + build + `","commit":"","capabilities":` + string(encoded) + `}` + "\nOBOARDEOF\n" +
		"  ;;\n" +
		"  -check) exit 0 ;;\n" +
		"  *) exit 2 ;;\n" +
		"esac\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil { // #nosec G306 -- test fixture must be executable
		t.Fatal(err)
	}
	return path
}

// A rate-limit-only change must not be allowed to mask a kernel that is already
// running an older operational configuration.
func TestApplyCoreConfigRuntimePolicyDoesNotMaskRuntimeDrift(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigA)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	// Disk already holds B while the kernel still runs A; the new task only
	// changes B's rate limits.
	writeCoreConfig(t, dir, coreConfigB)
	kernel.armRestart()
	r := newRuntimeTestRunner(t, dir, kernel)

	result, err := r.applyCoreConfigTask(63, model.ApplyCoreConfigTaskPayload{Config: coreConfigBRateLimit})
	if err != nil {
		t.Fatal(err)
	}
	if result["reload_strategy"] == "runtime_policy_only" {
		t.Fatalf("runtime policy update hid an operational drift: %#v", result)
	}
	if result["reload_strategy"] != "runtime_drift_restart" || result["runtime_drift"] != true {
		t.Fatalf("drift was not recovered: %#v", result)
	}
	if kernel.digest() != mustOperationalDigest(t, coreConfigBRateLimit) {
		t.Fatalf("kernel did not converge: loaded=%s", kernel.digest())
	}
}

// Changing an inbound listener is an operational change: it restarts the core
// and the restart is confirmed against the running process.
func TestApplyCoreConfigOperationalChangeUsesVerifiedRestartFallback(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigA)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	kernel.armRestart()
	r := newRuntimeTestRunner(t, dir, kernel)

	result, err := r.applyCoreConfigTask(64, model.ApplyCoreConfigTaskPayload{Config: coreConfigB})
	if err != nil {
		t.Fatal(err)
	}
	if result["reload_strategy"] != "restart_fallback" {
		t.Fatalf("operational change did not restart the core: %#v", result)
	}
	if result["runtime_verified"] != true || result["runtime_drift"] != false {
		t.Fatalf("restart was not verified against the kernel: %#v", result)
	}
	if kernel.digest() != mustOperationalDigest(t, coreConfigB) {
		t.Fatalf("kernel did not converge: loaded=%s", kernel.digest())
	}
}

// Agent may be upgraded before the kernel. A kernel without
// runtime_config_digest_v1 must keep the previous behaviour instead of being
// restarted on every deployment.
func TestApplyCoreConfigToleratesKernelWithoutRuntimeDigest(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigB)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), false)
	r := newRuntimeTestRunner(t, dir, kernel)
	boots := kernel.bootCount()

	result, err := r.applyCoreConfigTask(65, model.ApplyCoreConfigTaskPayload{Config: coreConfigB})
	if err != nil {
		t.Fatal(err)
	}
	if result["reload_strategy"] != "unchanged" {
		t.Fatalf("old kernel was not left alone: %#v", result)
	}
	if result["runtime_verified"] != false || result["runtime_verification"] != coreRuntimeVerificationUnsupported {
		t.Fatalf("old kernel was not reported as unsupported: %#v", result)
	}
	if kernel.bootCount() != boots {
		t.Fatalf("old kernel was restarted %d time(s)", kernel.bootCount()-boots)
	}
}

// An unreachable local API is not evidence of drift: restarting on it would
// drop sessions for a kernel that may be perfectly healthy.
func TestCoreRuntimeCheckTreatsUnreachableKernelAsUnverified(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigB)
	r := New(Config{StateDir: dir, CoreBinary: filepath.Join(dir, "missing-sb"), ReloadCommand: "none", RestartCommand: "none", ResourceProfile: "large"})
	r.coreClient = unixHTTPClient(filepath.Join(dir, "absent.sock"))

	check := r.checkCoreRuntimeConfig(context.Background(), []byte(coreConfigB))
	if check.Verification != coreRuntimeVerificationUnavailable {
		t.Fatalf("unreachable kernel was not reported as unavailable: %#v", check)
	}
	if check.drift() {
		t.Fatal("unreachable kernel was mistaken for runtime drift")
	}
}

func (k *fakeCoreKernel) answerStarting(reads int) {
	k.mu.Lock()
	k.startingReads = reads
	k.mu.Unlock()
}

// A kernel that has loaded its configuration but not finished starting reports
// no digest. That is not drift and not a missing capability: Agent keeps it
// unverified and polls, without asking /version or restarting it.
func TestCoreRuntimeCheckTreatsStartingKernelAsUnverified(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigB)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	kernel.answerStarting(1 << 20)
	r := newRuntimeTestRunner(t, dir, kernel)

	check := r.checkCoreRuntimeConfig(context.Background(), []byte(coreConfigA))
	if check.Verification != coreRuntimeVerificationUnavailable || !errors.Is(check.Err, errCoreRuntimeStarting) {
		t.Fatalf("starting kernel was not reported as unavailable: %#v", check)
	}
	if check.drift() || check.LoadedDigest != "" {
		t.Fatalf("starting kernel was mistaken for runtime drift: %#v", check)
	}
	if _, err := r.VerifyCoreRuntime(context.Background()); err == nil || !strings.Contains(err.Error(), "still starting") {
		t.Fatalf("verify-core-runtime accepted a starting kernel: %v", err)
	}
}

func TestAwaitCoreRuntimeConfigPollsThroughStartingKernel(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigB)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	kernel.answerStarting(2)
	r := newRuntimeTestRunner(t, dir, kernel)
	boots := kernel.bootCount()

	check := r.awaitCoreRuntimeConfig(context.Background(), []byte(coreConfigB), 5*time.Second)
	if !check.verified() || check.drift() {
		t.Fatalf("kernel was not verified once it finished starting: %#v", check)
	}
	if kernel.bootCount() != boots {
		t.Fatalf("a starting kernel was restarted %d time(s)", kernel.bootCount()-boots)
	}
}

func TestKernelSecurityReadsProfileFromStartingKernel(t *testing.T) {
	dir := t.TempDir()
	writeCoreConfig(t, dir, coreConfigB)
	kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), true)
	kernel.runtimeSecurityMode = "enhanced"
	kernel.answerStarting(1)
	r := newRuntimeTestRunner(t, dir, kernel)

	security, err := r.kernelSecurity(context.Background())
	if err != nil || security == nil || security.Mode != "enhanced" {
		t.Fatalf("starting kernel profile = %#v, %v", security, err)
	}
}

func TestScheduleAgentRestartArmsOnlyOneTimerPerProcess(t *testing.T) {
	r := New(Config{StateDir: t.TempDir(), ResourceProfile: "large"})
	calls := 0
	schedule := func() error {
		calls++
		return nil
	}
	for i := 0; i < 3; i++ {
		if err := r.scheduleAgentRestartWith(schedule); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("agent restart was scheduled %d times, want 1", calls)
	}
}

func TestScheduleAgentRestartRetriesAfterFailure(t *testing.T) {
	r := New(Config{StateDir: t.TempDir(), ResourceProfile: "large"})
	calls := 0
	failing := func() error {
		calls++
		return os.ErrPermission
	}
	if err := r.scheduleAgentRestartWith(failing); err == nil {
		t.Fatal("expected the first scheduling failure to be reported")
	}
	if err := r.scheduleAgentRestartWith(failing); err == nil {
		t.Fatal("a failed scheduling attempt must stay retryable")
	}
	if calls != 2 {
		t.Fatalf("scheduling was attempted %d times, want 2", calls)
	}
}

func TestControllerLinkDiagnosticsRedactCredentials(t *testing.T) {
	dir := t.TempDir()
	r := New(Config{StateDir: dir, ResourceProfile: "large"})
	now := time.Now().UTC()
	r.recordControllerLinkConnected(now)
	snapshot := r.recordControllerLinkClosed(now, 0, &controllerHandshakeError{StatusCode: http.StatusUnauthorized, Status: "401 Unauthorized"})
	if snapshot.DisconnectClass != controllerLinkClassHandshake || snapshot.HandshakeHTTPStatus != http.StatusUnauthorized {
		t.Fatalf("handshake rejection was not classified: %#v", snapshot)
	}
	if snapshot.ReconnectCount != 1 || snapshot.ConsecutiveFailures != 1 {
		t.Fatalf("link counters were not recorded: %#v", snapshot)
	}
	raw, err := os.ReadFile(filepath.Join(dir, controllerLinkStatePath))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Bearer") || strings.Contains(string(raw), "agent_token") {
		t.Fatalf("controller link diagnostics leaked credentials: %s", raw)
	}
	detail := scrubControllerLinkDetail("dial wss://controller.example/api/v1/agent/ws?agent_token=supersecret: connection reset")
	if strings.Contains(detail, "supersecret") {
		t.Fatalf("signed query was not redacted: %s", detail)
	}
}

func TestSSHListenerHandoffVerifiesKernelBeforeCommit(t *testing.T) {
	for _, verified := range []bool{true, false} {
		t.Run(fmt.Sprint(verified), func(t *testing.T) {
			dir := t.TempDir()
			writeCoreConfig(t, dir, coreConfigA)
			kernel := newFakeCoreKernel(t, filepath.Join(dir, "sing-box.json"), verified)
			r := newRuntimeTestRunner(t, dir, kernel)
			plan := authenticationTestPlan(t)
			plan.Inbounds[0].Users = nil
			if _, err := r.applySSHInbounds(plan); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = r.applySSHInbounds(model.SSHInboundPlan{}) })
			address := net.JoinHostPort("127.0.0.1", fmt.Sprint(plan.Inbounds[0].Port))
			config := fmt.Sprintf(`{"inbounds":[{"type":"snell","version":6,"auth_mode":"multi_psk","tag":"in-48","listen":"127.0.0.1","listen_port":%d}]}`, plan.Inbounds[0].Port)
			var bound net.Listener
			defer func() {
				if bound != nil {
					_ = bound.Close()
				}
			}()
			r.coreRestartCommand = func() error {
				if bound != nil {
					_ = bound.Close()
				}
				current, err := os.ReadFile(filepath.Join(dir, "sing-box.json"))
				if err != nil {
					return err
				}
				if strings.Contains(string(current), "in-48") {
					bound, err = net.Listen("tcp", address)
					if err != nil {
						return err
					}
				}
				kernel.boot()
				return nil
			}
			_, err := r.applyCoreConfigTask(65, model.ApplyCoreConfigTaskPayload{Config: config, SSHInbounds: &model.SSHInboundPlan{Version: 65}})
			if (err == nil) != verified || bound == nil {
				t.Fatalf("verified=%v bound=%v error=%v", verified, bound, err)
			}
			if !verified {
				conn, err := net.DialTimeout("tcp", address, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.Close()
				raw, err := r.stateRead(singBoxConfigFile)
				if err != nil || string(raw) != resolvedCoreConfig(t, coreConfigA) {
					t.Fatal("old configuration was not restored", err)
				}
			}
		})
	}
}
