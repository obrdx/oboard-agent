package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard-agent/internal/agentsecurity"
	"github.com/OboardProject/oboard-agent/internal/model"
	"github.com/OboardProject/oboard-agent/internal/stealth"
)

func TestScheduleAgentRestartRetriesAfterCooldown(t *testing.T) {
	r := New(Config{StateDir: t.TempDir(), ResourceProfile: "large"})
	r.agentRestartCooldown = 30 * time.Millisecond
	var calls atomic.Int32
	schedule := func() error {
		calls.Add(1)
		return nil
	}
	if err := r.scheduleAgentRestartWith(schedule); err != nil {
		t.Fatal(err)
	}
	if err := r.scheduleAgentRestartWith(schedule); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("rapid calls scheduled %d restarts, want 1", calls.Load())
	}
	time.Sleep(45 * time.Millisecond)
	if err := r.scheduleAgentRestartWith(schedule); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("post-cooldown call scheduled %d restarts, want 2", calls.Load())
	}
}

func TestWindowsAgentRestartScriptStopsRetriesAndLogs(t *testing.T) {
	script := windowsAgentRestartScript("oboard-agent", `C:\ProgramData\oboard-agent\log\o'board.log`)
	for _, want := range []string{
		"$svc = 'oboard-agent'",
		"o''board.log",
		"Stop-Service -Name $svc -Force",
		"Start-Service -Name $svc",
		"sc.exe stop $svc",
		"Add-Content -LiteralPath $log",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("windows restart script missing %q:\n%s", want, script)
		}
	}
}

func TestAgentServiceDefaultsToOBoardAgent(t *testing.T) {
	r := New(Config{StateDir: t.TempDir()})
	if got := r.AgentService(); got != "oboard-agent" {
		t.Fatalf("AgentService() = %q, want oboard-agent", got)
	}
	r2 := New(Config{StateDir: t.TempDir(), AgentService: "customsvc"})
	if got := r2.AgentService(); got != "customsvc" {
		t.Fatalf("AgentService() = %q, want customsvc", got)
	}
}

func TestReconcileUpdateArtifactsCleansStealthAndLegacyStageDirs(t *testing.T) {
	dir := t.TempDir()
	key, err := stealth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id := stealth.Identity{
		AgentName: "agentproc1", CoreName: "coreproc01", RealmName: "realmproc1",
		InstallDirName: "instdir001", ConfigDirName: "cfgdir0001", StateDirName: "statedir01",
		AgentLogName: "agentlog01", CoreLogName: "corelog001", SocketName: "socket0001",
		SshdName: "sshdproc01", SshName: "sshproc001", StagingPrefix: "stagepfx01",
		ConfigFileName: "cfgfile001", KeyFileName: "keyfile001",
	}
	agentPath := filepath.Join(dir, id.AgentName)
	corePath := filepath.Join(dir, id.CoreName)
	if err := os.WriteFile(agentPath, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corePath, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	origExe := osExecutable
	osExecutable = func() (string, error) { return agentPath, nil }
	t.Cleanup(func() { osExecutable = origExe })

	r := New(Config{
		StateDir:     t.TempDir(),
		CoreBinary:   corePath,
		AgentService: id.AgentName,
		CoreService:  id.CoreName,
		Stealth:      &stealth.Settings{Identity: id, KeyPath: filepath.Join(dir, id.KeyFileName)},
		StealthKey:   key,
	})
	oldTime := time.Now().Add(-48 * time.Hour)
	staleDirs := []string{
		filepath.Join(dir, "."+id.StagingPrefix+"-stage"),
		filepath.Join(dir, ".oboard-signed-update-stage"),
		filepath.Join(dir, ".oboard-update-stage"),
	}
	for _, p := range staleDirs {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	freshDir := filepath.Join(dir, "."+id.StagingPrefix+"-new.123")
	if err := os.MkdirAll(freshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	r.reconcileUpdateArtifacts()
	for _, p := range staleDirs {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("stale stage dir %s was not removed: %v", p, err)
		}
	}
	if _, err := os.Stat(freshDir); err != nil {
		t.Fatalf("fresh staging dir was removed prematurely: %v", err)
	}
}

func TestApplyStealthEnableSwitchesDeployedCoreService(t *testing.T) {
	commands := fakeSwitchEnvironment(t, "systemd")
	installDir, configParent, _, configPath, stateDir := standardLayoutFixture(t)
	unitRedirect := filepath.Join(configParent, "units")
	origUnitDir := unitDirForManager
	unitDirForManager = func(string) string { return unitRedirect }
	t.Cleanup(func() { unitDirForManager = origUnitDir })

	deployedConfig := `{"log":{"level":"warn"},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := os.WriteFile(filepath.Join(stateDir, singBoxConfigFile), []byte(deployedConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := runnerForSwitch(t, installDir, configPath, stateDir)
	kernel := newFakeCoreKernel(t, filepath.Join(stateDir, singBoxConfigFile), true)
	runner.coreClient = kernel.client
	runner.coreServiceActiveCheck = func() error { return nil }

	result, err := runner.applyStealthTask(`{"enable":true}`)
	if err != nil {
		t.Fatalf("enable stealth with deployed core failed: %v (%#v)", err, result)
	}
	newCore, _ := result["core_service"].(string)
	if newCore == "" || newCore == "oboard-sb" {
		t.Fatalf("unexpected core_service %q", newCore)
	}
	sawStopOld, sawStartNew := false, false
	for _, cmd := range *commands {
		if cmd == "systemctl stop oboard-sb" {
			sawStopOld = true
		}
		if cmd == "systemctl start "+newCore {
			sawStartNew = true
		}
	}
	if !sawStopOld || !sawStartNew {
		t.Fatalf("switchCoreService did not stop oboard-sb and start %s; commands=%v", newCore, *commands)
	}
}

func TestStealthLogPathsAndServiceControlAliases(t *testing.T) {
	dir := t.TempDir()
	key, err := stealth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id := stealth.Identity{
		AgentName: "agentproc2", CoreName: "coreproc02", RealmName: "realmproc2",
		InstallDirName: "instdir002", ConfigDirName: "cfgdir0002", StateDirName: "statedir02",
		AgentLogName: "agentlog02", CoreLogName: "corelog002", SocketName: "socket0002",
		SshdName: "sshdproc02", SshName: "sshproc002", StagingPrefix: "stagepfx02",
		ConfigFileName: "cfgfile002", KeyFileName: "keyfile002",
	}
	r := New(Config{
		StateDir:     dir,
		AgentService: id.AgentName,
		CoreService:  id.CoreName,
		CoreSocket:   filepath.Join(dir, id.SocketName+".sock"),
		Stealth:      &stealth.Settings{Identity: id, KeyPath: filepath.Join(dir, id.KeyFileName)},
		StealthKey:   key,
	})
	logDir := t.TempDir()
	r.logDir = logDir

	if got, want := r.agentLogPath(), filepath.Join(logDir, id.AgentLogName+".log"); got != want {
		t.Fatalf("agentLogPath() = %q, want %q", got, want)
	}
	if got, want := r.coreLogPath(), filepath.Join(logDir, id.CoreLogName+".log"); got != want {
		t.Fatalf("coreLogPath() = %q, want %q", got, want)
	}
	if got, want := r.serviceLogPath("oboard-sb"), filepath.Join(logDir, id.CoreLogName+".log"); got != want {
		t.Fatalf("serviceLogPath(oboard-sb) = %q, want %q", got, want)
	}
	managed := r.managedLogs()
	if len(managed) != 2 || managed[0].Path != r.agentLogPath() || managed[1].Path != r.coreLogPath() {
		t.Fatalf("managedLogs() = %+v", managed)
	}

	console := &managementConsole{config: r.Config()}
	if got, want := console.logPathForService(id.CoreName), filepath.Join(platformLogDir(), id.CoreLogName+".log"); got != want {
		t.Fatalf("managementConsole.logPathForService = %q, want %q", got, want)
	}

	// Canonical aliases must map onto active stealth unit names.
	if resolved, ok := r.resolveManagedService("oboard-sb"); !ok || resolved != id.CoreName {
		t.Fatalf("resolveManagedService(oboard-sb) = (%q, %v), want (%q, true)", resolved, ok, id.CoreName)
	}
	if resolved, ok := r.resolveManagedService("oboard-agent"); !ok || resolved != id.AgentName {
		t.Fatalf("resolveManagedService(oboard-agent) = (%q, %v), want (%q, true)", resolved, ok, id.AgentName)
	}
	if _, ok := r.resolveManagedService("sshd"); ok {
		t.Fatal("unexpected unmanaged service accepted")
	}

	// Restarting canonical "oboard-sb" on a stealth host must NOT call scheduleAgentRestart.
	var agentRestarts atomic.Int32
	r.agentRestartCommand = func() error { agentRestarts.Add(1); return nil }
	_, _ = r.restartManagedService("oboard-sb")
	if agentRestarts.Load() != 0 {
		t.Fatalf("restartManagedService(oboard-sb) restarted the Agent (%d times) instead of core", agentRestarts.Load())
	}
}

func TestStealthStateFilesAndPlaintextFailClosed(t *testing.T) {
	dir := t.TempDir()
	key, err := stealth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// Verify newly added state files are registered in stateTopLevelFiles.
	registered := map[string]bool{}
	for _, f := range stateTopLevelFiles {
		registered[f] = true
	}
	for _, required := range []string{"account-activity-pending.json", "vpngate-state.json", cfMeshStateFilename} {
		if !registered[required] {
			t.Fatalf("stateTopLevelFiles missing %q", required)
		}
	}

	r := New(Config{StateDir: dir, StealthKey: key})
	if err := r.saveCFMeshLocalState(cfMeshLocalState{Organization: "org-test", MeshCIDR: "100.96.0.0/12"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, cfMeshStateFilename)); !os.IsNotExist(err) {
		t.Fatalf("plaintext cf-mesh.json leaked in stealth mode")
	}
	rawCF, err := os.ReadFile(r.cfMeshStatePath())
	if err != nil || !stealth.IsEncrypted(rawCF) {
		t.Fatalf("stealth cf-mesh state not encrypted: err=%v encrypted=%v", err, stealth.IsEncrypted(rawCF))
	}
	loadedCF, ok := r.loadCFMeshLocalState()
	if !ok || loadedCF.Organization != "org-test" {
		t.Fatalf("loadCFMeshLocalState() = (%+v, %v)", loadedCF, ok)
	}

	r.writeSocketTuningStatus(socketTuningStatus{State: "applied"})
	if _, err := os.Stat(filepath.Join(dir, "socket-tuning.json")); !os.IsNotExist(err) {
		t.Fatal("plaintext socket-tuning.json leaked in stealth mode")
	}
	rawSock, err := os.ReadFile(r.statePath("socket-tuning.json"))
	if err != nil || !stealth.IsEncrypted(rawSock) {
		t.Fatalf("stealth socket-tuning state not encrypted: err=%v encrypted=%v", err, stealth.IsEncrypted(rawSock))
	}

	// Plaintext local-security policy must be rejected when stealth key is active.
	secPath := filepath.Join(dir, "sec.bin")
	if err := os.WriteFile(secPath, []byte(`{"version":1,"mode":"standard"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	secStore := agentsecurity.NewStore(secPath, key)
	if _, err := secStore.Load(); err == nil {
		t.Fatal("agentsecurity.Store accepted plaintext policy in stealth mode")
	}

	// Plaintext remote exec journal must be rejected when stealth key is active.
	journalDir := filepath.Join(dir, "exec-journal")
	if err := os.MkdirAll(journalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	j := newRemoteExecJournal(journalDir, key)
	if err := os.WriteFile(j.path("req-plain"), []byte(`{"request_id":"req-plain","digest":"d","state":"completed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Begin("req-plain", "d"); err == nil {
		t.Fatal("remoteExecJournal accepted plaintext record in stealth mode")
	}

	// Plaintext runtime-secrets.key must be rejected in stealth mode.
	if err := os.WriteFile(r.statePath(runtimeSecretsKey), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.runtimeStorageKey(); err == nil {
		t.Fatal("runtimeStorageKey accepted plaintext key in stealth mode")
	}

	// Plaintext runtime-clock state must be ignored in stealth mode.
	clockDir := t.TempDir()
	plainClock := runtimeClockState{Enabled: true, ReferenceTime: time.Now().Add(time.Hour).UTC(), LocalTime: time.Now().UTC(), Source: "ntp", CheckedAt: time.Now().UTC()}
	clockBytes, _ := json.Marshal(plainClock)
	if err := os.WriteFile(filepath.Join(clockDir, stealth.PhysicalName(key, runtimeClockStateFile)), clockBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := newRuntimeClock(clockDir, key)
	if rc.Active() {
		t.Fatal("runtimeClock restored unencrypted state in stealth mode")
	}
}

func TestSSHInboundPasswordAndRouteChangeRebuildsAndCountersRaceFree(t *testing.T) {
	alice := testSSHInboundUser(19, "alice", "pass-1")
	alice.PathID = 10
	alice.RouteKind = "kernel"
	alice.RouteInboundTag = "in-a"
	alice.RouteAuthUser = "alice"
	plan := model.SSHInboundPlan{
		Version: 1,
		Inbounds: []model.SSHInbound{{
			InboundID: 71, ServerID: 1, Name: "ssh-1", ListenIP: "127.0.0.1", Port: 2222, Enabled: true,
			Users: []model.SSHInboundUser{alice},
		}},
	}
	mgr := &sshInboundManager{
		listeners: map[int64]*managedSSHInbound{
			71: {
				plan:     plan.Inbounds[0],
				auth:     sshInboundCredentials(plan.Inbounds[0].Users),
				counters: map[int64]*sshInboundCounter{19: {epoch: "e1", usage: &sshInboundUserUsage{periods: map[string]*sshInboundUsagePeriod{}}}},
			},
		},
		usage: map[int64]*sshInboundUserUsage{},
	}

	// Status-only change is compatible.
	statusOnly := plan
	statusOnly.Inbounds = []model.SSHInbound{plan.Inbounds[0]}
	statusOnly.Inbounds[0].Users = []model.SSHInboundUser{alice}
	statusOnly.Inbounds[0].Users[0].CredentialStatus = "reject_new"
	if !mgr.credentialStateOnlyCompatible(statusOnly) {
		t.Fatal("credential status-only update should be compatible")
	}

	// Password rotation must NOT be treated as runtime-only.
	passChange := plan
	passChange.Inbounds = []model.SSHInbound{plan.Inbounds[0]}
	passChange.Inbounds[0].Users = []model.SSHInboundUser{alice}
	passChange.Inbounds[0].Users[0].Password = "pass-2"
	if mgr.credentialStateOnlyCompatible(passChange) {
		t.Fatal("password rotation must force rebuild, not runtime-only update")
	}

	// Route change must NOT be treated as runtime-only.
	routeChange := plan
	routeChange.Inbounds = []model.SSHInbound{plan.Inbounds[0]}
	routeChange.Inbounds[0].Users = []model.SSHInboundUser{alice}
	routeChange.Inbounds[0].Users[0].RouteInboundTag = "in-b"
	if mgr.credentialStateOnlyCompatible(routeChange) {
		t.Fatal("route change must force rebuild, not runtime-only update")
	}

	// Concurrent counter reads/writes under -race must not panic or race.
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := int64(20); i < 60; i++ {
			next := plan
			u := testSSHInboundUser(i, "user-"+string(rune('a'+(i%26))), "pw")
			next.Inbounds = []model.SSHInbound{plan.Inbounds[0]}
			next.Inbounds[0].Users = []model.SSHInboundUser{alice, u}
			mgr.applyCredentialStates(next)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			_ = mgr.snapshot()
			_ = mgr.trafficPolicyUsers()
		}
	}()
	go func() {
		defer wg.Done()
		for i := int64(19); i < 60; i++ {
			_ = mgr.listeners[71].counterFor(i)
		}
	}()
	wg.Wait()
}

func TestApplyCoreConfigRollbacksOnAuthFailureAndVerificationDrift(t *testing.T) {
	dir := t.TempDir()
	core := writeFakeCoreBinaryWithCapabilities(t, dir, "build-auth", []string{"authorization_lease_v1", coreRuntimeDigestCapability})
	issued := time.Now().UTC()
	expires := issued.Add(4 * time.Minute).Format(time.RFC3339Nano)
	previous := `{"log":{"level":"warn"},"inbounds":[{"tag":"in-a","type":"socks","listen":"127.0.0.1","listen_port":11111}],"_oboard":{"rate_limits":{"users":{"alice":{"user_id":7,"authorization_key":"k-alice","lease_bytes":100}}},"authorization":{"revision":1,"issued_at":"` + issued.Format(time.RFC3339Nano) + `","grants":{"k-alice":"` + expires + `"}}}}`
	nextMeta := `{"log":{"level":"warn"},"inbounds":[{"tag":"in-a","type":"socks","listen":"127.0.0.1","listen_port":11111}],"_oboard":{"rate_limits":{"users":{"alice":{"user_id":7,"authorization_key":"k-alice","lease_bytes":200}}},"authorization":{"revision":2,"issued_at":"` + issued.Add(time.Second).Format(time.RFC3339Nano) + `","grants":{}}}}`
	writeCoreConfig(t, dir, previous)
	expectedPrev, err := os.ReadFile(filepath.Join(dir, singBoxConfigFile))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Metadata-only branch: authorization push fails -> sing-box.json must be restored.
	kernel := newFakeCoreKernel(t, filepath.Join(dir, singBoxConfigFile), true)
	r := newRuntimeTestRunnerWithCore(t, dir, kernel, core)
	r.coreClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/authorization/config" {
			return nil, errors.New("injected auth apply failure")
		}
		return kernel.client.Transport.RoundTrip(req)
	})}
	result, err := r.applyCoreConfigTask(10, model.ApplyCoreConfigTaskPayload{Config: nextMeta})
	if err == nil || result["reload_strategy"] != "runtime_authorization_sync_failed" {
		t.Fatalf("expected runtime_authorization_sync_failed, got result=%#v err=%v", result, err)
	}
	onDisk, err := os.ReadFile(filepath.Join(dir, singBoxConfigFile))
	if err != nil || strings.TrimSpace(string(onDisk)) != strings.TrimSpace(string(expectedPrev)) {
		t.Fatalf("metadata-only auth failure left unapplied config on disk: %s", onDisk)
	}

	// 2. Restart branch: restart verification reports drift -> sing-box.json must be rolled back.
	dir2 := t.TempDir()
	writeCoreConfig(t, dir2, previous)
	expectedPrev2, err := os.ReadFile(filepath.Join(dir2, singBoxConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	kernel2 := newFakeCoreKernel(t, filepath.Join(dir2, singBoxConfigFile), true)
	// Keep kernel2 pinned on the old config even after restart so awaitCoreRuntimeConfig sees drift.
	r2 := newRuntimeTestRunner(t, dir2, kernel2)
	r2.coreRestartCommand = func() error { return nil }
	nextOp := `{"log":{"level":"debug"},"inbounds":[{"tag":"in-b","type":"socks","listen":"127.0.0.1","listen_port":22222}]}`
	res2, err := r2.applyCoreConfigTask(11, model.ApplyCoreConfigTaskPayload{Config: nextOp})
	if err == nil || res2["reload_strategy"] != "restart_verification_failed" {
		t.Fatalf("expected restart_verification_failed, got result=%#v err=%v", res2, err)
	}
	onDisk2, err := os.ReadFile(filepath.Join(dir2, singBoxConfigFile))
	if err != nil || strings.TrimSpace(string(onDisk2)) != strings.TrimSpace(string(expectedPrev2)) {
		t.Fatalf("restart verification failure did not roll back sing-box.json: %s", onDisk2)
	}
}

func TestNormalizeOperationalCoreConfigPreservesStaticRateLimitUsers(t *testing.T) {
	// Controller-rewritten config: runtime-managed inbound has empty users: [],
	// while a static inbound user ("bob") remains in _oboard.rate_limits.users.
	rewritten := []byte(`{
		"inbounds":[
			{"tag":"in-vless","type":"vless","users":[]},
			{"tag":"in-mieru","type":"mieru","users":[{"name":"bob"}]}
		],
		"outbounds":[{"tag":"direct","type":"direct"},{"tag":"userselector-in-vless","type":"user-selector"}],
		"_oboard":{
			"runtime_users":{"inbounds":["in-vless"]},
			"rate_limits":{"users":{"bob":{"user_id":8,"authorization_key":"k-bob","billable":true}}}
		}
	}`)
	normalized, err := normalizeOperationalCoreConfig(rewritten)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(normalized, &obj); err != nil {
		t.Fatal(err)
	}
	meta := obj["_oboard"].(map[string]any)
	limits, ok := meta["rate_limits"].(map[string]any)
	if !ok {
		t.Fatalf("rate_limits was wiped out: %s", normalized)
	}
	users, ok := limits["users"].(map[string]any)
	if !ok || users["bob"] == nil {
		t.Fatalf("static inbound user bob was stripped from rate_limits.users: %s", normalized)
	}
}

func TestCFMeshCacheDiscardsTimedOutSnapshotAndNonBlockingMiss(t *testing.T) {
	dir := t.TempDir()
	r := New(Config{StateDir: dir})
	r.cfMeshOSOverride = "linux"
	r.cfMeshArchOverride = "amd64"
	r.cfMeshLookPath = func(name string) bool { return name == "warp-cli" }
	if err := r.saveCFMeshLocalState(cfMeshLocalState{Organization: "org-1", MeshCIDR: "100.96.0.0/12"}); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	r.cfMeshExec = func(ctx context.Context, name string, args ...string) (string, error) {
		select {
		case <-release:
			return "", errors.New("done")
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	// Cache miss must return immediately (non-blocking) without waiting for the command.
	start := time.Now()
	if got := r.cachedCFMeshHealth(); got != nil {
		t.Fatalf("expected nil on cache miss, got %+v", got)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("cachedCFMeshHealth blocked control loop for %s on cache miss", elapsed)
	}
	close(release)
	// Wait for the background refresh to finish before returning.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r.cfMeshMu.Lock()
		busy := r.cfMeshRefreshing
		r.cfMeshMu.Unlock()
		if !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStealthReinstallRemovesEncryptedLocalSecurityAndConfigDir(t *testing.T) {
	commands := fakeSwitchEnvironment(t, "systemd")
	_ = commands
	root := t.TempDir()
	installDir := filepath.Join(root, "opt", "instdir003")
	configParent := filepath.Join(root, "etc")
	stateParent := filepath.Join(root, "var")
	unitDir := filepath.Join(root, "units")
	logDir := filepath.Join(root, "log")
	runDir := filepath.Join(root, "run")
	for _, d := range []string{installDir, configParent, stateParent, unitDir, logDir, runDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	id := stealth.Identity{
		AgentName: "agentproc3", CoreName: "coreproc03", RealmName: "realmproc3",
		InstallDirName: "instdir003", ConfigDirName: "cfgdir0003", StateDirName: "statedir03",
		AgentLogName: "agentlog03", CoreLogName: "corelog003", SocketName: "socket0003",
		SshdName: "sshdproc03", SshName: "sshproc003", StagingPrefix: "stagepfx03",
		ConfigFileName: "cfgfile003", KeyFileName: "keyfile003",
	}
	layout := stealth.ResolveLayout(id, installDir, configParent, stateParent)
	layout.AgentLog = filepath.Join(logDir, id.AgentLogName+".log")
	layout.CoreLog = filepath.Join(logDir, id.CoreLogName+".log")
	layout.CoreSocket = filepath.Join(runDir, id.SocketName+".sock")
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(layout.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := stealth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := stealth.SaveKey(layout.KeyPath, key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layout.ConfigPath, []byte("cfg"), 0o600); err != nil {
		t.Fatal(err)
	}
	stealthLocalSec := filepath.Join(layout.ConfigDir, stealth.PhysicalName(key, "local-security.json"))
	if err := os.WriteFile(stealthLocalSec, []byte("enc-policy"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := stealthBootstrapOptions{Manager: "systemd", UnitDir: unitDir, ConfigParent: configParent, StateParent: stateParent, LogDir: logDir, RunDir: runDir}
	if err := removePreviousInstall(opts, layout); err != nil {
		t.Fatalf("removePreviousInstall failed: %v", err)
	}
	if _, err := os.Stat(stealthLocalSec); !os.IsNotExist(err) {
		t.Fatalf("encrypted local-security file survived removePreviousInstall: %v", err)
	}
	if _, err := os.Stat(layout.ConfigDir); !os.IsNotExist(err) {
		t.Fatalf("stealth config dir survived removePreviousInstall (ENOTEMPTY): %v", err)
	}
}

func TestRemoteTerminalSessionCapReservesSlotWithoutTOCTOU(t *testing.T) {
	r := New(Config{StateDir: t.TempDir()})
	// Fill all slots up to interactiveMaxSessions.
	r.interactiveMu.Lock()
	r.terminalSessions = map[string]*terminalSession{}
	for i := 0; i < interactiveMaxSessions; i++ {
		id := "existing-" + string(rune('a'+i))
		r.terminalSessions[id] = &terminalSession{id: id, stop: make(chan struct{})}
	}
	r.interactiveMu.Unlock()

	var failedReasons sync.Map
	r.setControlSend(func(payload any, _ bool) error {
		if m, ok := payload.(map[string]any); ok && m["type"] == "interactive_failed" {
			failedReasons.Store(m["session_id"], m["reason"])
		}
		return nil
	})
	env := model.InteractivePrepareEnvelope{SessionID: "over-limit", ServerID: 1, Nonce: "n", ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339)}
	r.runTerminalSession(env, 80, 24, "minimal", "secret")
	reason, ok := failedReasons.Load("over-limit")
	if !ok || reason != interactiveReasonSessionLimit {
		t.Fatalf("expected session limit rejection, got ok=%v reason=%v", ok, reason)
	}

	// Free one slot and verify failed AgentLink validation releases the reserved slot cleanly.
	r.interactiveMu.Lock()
	delete(r.terminalSessions, "existing-a")
	r.interactiveMu.Unlock()
	env2 := model.InteractivePrepareEnvelope{SessionID: "bad-link", ServerID: 1, Nonce: "n2", ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339)}
	r.runTerminalSession(env2, 80, 24, "minimal", "secret")
	r.interactiveMu.Lock()
	_, leaked := r.terminalSessions["bad-link"]
	r.interactiveMu.Unlock()
	if leaked {
		t.Fatal("reserved terminal session slot leaked after pre-dial failure")
	}
}

func TestConnectionAuditAndPresenceUseLogicalClock(t *testing.T) {
	logical := time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return logical
	}
	acc := newConnectionAuditAccumulator(true, nowFn)
	acc.setCollectionPolicy(auditCollectionPolicy{Mode: "standard"})
	sess := acc.startSession(connectionAuditSnapshotItem{UserID: 7, InboundID: 1, SourceIP: "203.0.113.5", Network: "tcp"})
	sess.addTraffic(true, 128)
	// Step clock backwards to verify drain clamps CollectionEndedAt >= CollectionStartedAt.
	clockMu.Lock()
	logical = logical.Add(-10 * time.Minute)
	clockMu.Unlock()
	sess.finish()

	items := acc.drain()
	if len(items) != 1 {
		t.Fatalf("drained %d items, want 1", len(items))
	}
	cStart, err := time.Parse(time.RFC3339Nano, items[0].CollectionStartedAt)
	if err != nil || cStart.Year() != 2028 {
		t.Fatalf("CollectionStartedAt did not use logical clock: %q (%v)", items[0].CollectionStartedAt, err)
	}
	cEnd, err := time.Parse(time.RFC3339Nano, items[0].CollectionEndedAt)
	if err != nil || cEnd.Before(cStart) {
		t.Fatalf("backward clock step not clamped: start=%s end=%s", items[0].CollectionStartedAt, items[0].CollectionEndedAt)
	}

	// Verify presence expiration compares against Runner's logical clock, not host wall clock.
	r := New(Config{StateDir: t.TempDir(), ConnectionAuditEnabled: true})
	logicalNow := time.Now().Add(-30 * time.Minute).UTC()
	if err := r.clock.Apply(true, logicalNow, "ntp", logicalNow); err != nil {
		t.Fatal(err)
	}
	r.connectionAudit = newConnectionAuditAccumulator(true, r.clock.Now)
	r.connectionAudit.setCollectionPolicy(auditCollectionPolicy{Mode: "standard"})
	r.connectionAudit.recordCredentialRejected(connectionAuditSnapshotItem{UserID: 7, InboundID: 1, SourceIP: "203.0.113.9", Network: "tcp"})
	delta, _ := r.collectConnectionPresenceDelta(context.Background())
	if len(delta.Events) != 1 {
		t.Fatalf("valid logical-clock presence event dropped by wall-clock check: %+v", delta)
	}
}

func TestRemoteExecLaunchFailureLogsServicesAndInterruptedJournal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix binary launch test")
	}
	dir := t.TempDir()
	r := New(Config{StateDir: dir, CommandTimeoutSeconds: 10})

	// 1. Nonexistent executable must fail with non-zero exit code and error, NOT ExitCode: 0 succeeded.
	payload, _ := json.Marshal(model.RemoteExecTaskPayload{
		RequestID: "req-missing-bin",
		Origin:    model.RemoteExecOriginMCP,
		Command:   model.RemoteExecCommand{Mode: model.RemoteExecModeArgv, Argv: []string{"/nonexistent-oboard-binary-xyz"}},
		Limits:    model.RemoteExecLimits{TimeoutSeconds: 5},
	})
	status, raw := r.executeRemoteExecTask(model.AgentTask{PayloadJSON: string(payload)})
	if status != "failed" {
		t.Fatalf("missing binary returned status=%q raw=%s, want failed", status, raw)
	}
	var res model.RemoteExecResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == 0 || res.Error == "" {
		t.Fatalf("missing binary result = %+v, want non-zero exit_code and error", res)
	}

	// 2. Windows shells must be blocked in argv mode.
	for _, shell := range []string{"cmd.exe", "powershell.exe", "pwsh.exe", "wsl.exe"} {
		if !remoteExecArgvIsShellName(shell) {
			t.Fatalf("remoteExecArgvIsShellName(%q) = false, want true", shell)
		}
	}

	// 3. RemoteOperationLogs must honor payload.Services and payload.Service.
	logDir := t.TempDir()
	r.logDir = logDir
	if err := os.WriteFile(filepath.Join(logDir, "oboard-sb.log"), []byte("core-line-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "oboard-agent.log"), []byte("agent-line-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := r.runRemoteOperation(model.RemoteOperationTaskPayload{
		Kind:     model.RemoteOperationLogs,
		Services: "core",
		Lines:    10,
	})
	if err != nil {
		t.Fatalf("runRemoteOperation logs core: %v", err)
	}
	logsMap, _ := out["logs"].(map[string]any)
	if logsMap["core"] == nil || logsMap["agent"] != nil {
		t.Fatalf("expected only core logs, got %#v", logsMap)
	}

	// 4. Stale "running" journal entry from a crashed previous PID must report interrupted, not stuck already_running.
	j := newRemoteExecJournal(filepath.Join(dir, "journal-crash"), nil)
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := remoteExecJournalRecord{RequestID: "req-crashed", Digest: "abc", State: remoteExecStateRunning, OwnerPID: os.Getpid() + 99999, StartedAt: time.Now().UTC()}
	rawStale, _ := json.Marshal(stale)
	if err := os.WriteFile(j.path("req-crashed"), rawStale, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Begin("req-crashed", "abc"); !errors.Is(err, errRemoteExecInterrupted) {
		t.Fatalf("expected errRemoteExecInterrupted for crashed PID record, got %v", err)
	}
}

func TestTruncateLogToTailPreservesOpenInode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("0123456789abcdefghij"); err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := truncateLogToTail(path, 5); err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(beforeInfo, afterInfo) {
		t.Fatal("truncateLogToTail replaced inode instead of truncating in place")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "fghij" {
		t.Fatalf("truncated tail = %q, want %q", data, "fghij")
	}
	// Subsequent writes to the existing open append FD must land in the live file.
	if _, err := f.WriteString("XYZ"); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil || string(data) != "fghijXYZ" {
		t.Fatalf("after append = %q, want %q", data, "fghijXYZ")
	}
}

func TestValidateSingBoxFailsClosedWhenManagedBinaryMissing(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sing-box.json")
	if err := os.WriteFile(cfgPath, []byte(`{"inbounds":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := New(Config{StateDir: dir, CoreBinary: filepath.Join(dir, "nonexistent-sb"), RestartCommand: "auto"})
	if err := r.validateSingBox(r.coreBinary(), cfgPath, 2*time.Second); err == nil {
		t.Fatal("validateSingBox failed open when managed core binary was missing")
	}
}

func TestMTUHostValidationProbeWarpAndACMEEmail(t *testing.T) {
	if m := routeMTU("-invalid-flag", time.Second); m.Available || m.Error == "" {
		t.Fatalf("routeMTU accepted unsafe host: %+v", m)
	}
	if m := tracepathMTU("-invalid-flag", time.Second); m.Available || m.Error == "" {
		t.Fatalf("tracepathMTU accepted unsafe host: %+v", m)
	}
	if monitorNetworkInterface("cloudflarewarp") || monitorNetworkInterface("CloudflareWARP") {
		t.Fatal("monitorNetworkInterface must exclude cloudflarewarp")
	}
	if validACMEAccountEmail("-flag@example.com") || validACMEAccountEmail("bad email@example.com") || validACMEAccountEmail("no-at-sign") {
		t.Fatal("validACMEAccountEmail accepted invalid email")
	}
	if !validACMEAccountEmail("ops@example.com") {
		t.Fatal("validACMEAccountEmail rejected valid email")
	}
	redacted := trimAgentACMEOutput("Authorization: Bearer secret-token-123456")
	if strings.Contains(redacted, "secret-token-123456") {
		t.Fatalf("trimAgentACMEOutput did not redact bearer token: %q", redacted)
	}
}
