package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard-agent/internal/model"
)

func TestApplySSHTunnelRejectsImmediateProcessFailure(t *testing.T) {
	binDir := t.TempDir()
	sshPath := filepath.Join(binDir, "ssh")
	if err := os.WriteFile(sshPath, []byte("#!/bin/sh\nexit 23\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	runner := &Runner{}
	runner.storeConfig(Config{StateDir: t.TempDir()})
	dir := filepath.Join(runner.stateDir(), tunnelsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	err := runner.applySSHTunnel(dir, model.Tunnel{ID: 1, Name: "broken", Type: model.TunnelTypeSSH, TargetEndpoint: "203.0.113.10", TargetPort: 22, ConfigJSON: `{"user":"root","key_path":"/tmp/test-key","local_forward":"127.0.0.1:30001:127.0.0.1:31001"}`})
	if err == nil || !strings.Contains(err.Error(), "before forwarding became ready") {
		t.Fatalf("error = %v, want immediate SSH failure", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "ssh-1.pid")); !os.IsNotExist(statErr) {
		t.Fatalf("failed tunnel must not leave pid file: %v", statErr)
	}
}

func TestApplySSHTunnelKeepsLongRunningForward(t *testing.T) {
	binDir := t.TempDir()
	sshPath := filepath.Join(binDir, "ssh")
	if err := os.WriteFile(sshPath, []byte("#!/bin/sh\ntrap 'exit 0' TERM\nwhile :; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	runner := &Runner{}
	runner.storeConfig(Config{StateDir: t.TempDir()})
	dir := filepath.Join(runner.stateDir(), tunnelsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runner.applySSHTunnel(dir, model.Tunnel{ID: 2, Name: "ready", Type: model.TunnelTypeSSH, TargetEndpoint: "203.0.113.10", TargetPort: 22, ConfigJSON: `{"user":"root","key_path":"/tmp/test-key","local_forward":"127.0.0.1:30002:127.0.0.1:31002"}`}); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(dir, "ssh-2.pid")
	if _, err := os.Stat(pidPath); err != nil {
		t.Fatalf("ready tunnel pid file: %v", err)
	}
	if err := stopManagedProcess(pidPath); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelPackageInstallCommands(t *testing.T) {
	tests := []struct {
		manager string
		kind    string
		binary  string
		pkg     string
	}{
		{"apk", "wireguard", "apk", "wireguard-tools"},
		{"apt", "ssh_client", "apt-get", "openssh-client"},
		{"dnf", "ssh_server", "dnf", "openssh-server"},
		{"yum", "wireguard", "yum", "wireguard-tools"},
		{"pacman", "ssh_client", "pacman", "openssh"},
		{"zypper", "ssh_server", "zypper", "openssh"},
	}
	for _, tt := range tests {
		name, args, _, err := tunnelPackageInstallCommand(tt.manager, tt.kind)
		if err != nil {
			t.Fatalf("%s/%s: %v", tt.manager, tt.kind, err)
		}
		if name != tt.binary || !strings.Contains(strings.Join(args, " "), tt.pkg) {
			t.Fatalf("%s/%s command = %s %v", tt.manager, tt.kind, name, args)
		}
	}
	if _, _, _, err := tunnelPackageInstallCommand("unknown", "wireguard"); err == nil {
		t.Fatal("unknown package manager must fail")
	}
}

func TestStopManagedProcessRefusesMismatchedPIDRecord(t *testing.T) {
	pidPath := filepath.Join(t.TempDir(), "ssh-9.pid")
	record := `{"pid":` + fmt.Sprint(os.Getpid()) + `,"command":"ssh","start_token":"wrong"}`
	if err := os.WriteFile(pidPath, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stopManagedProcess(pidPath); err == nil || !strings.Contains(err.Error(), "refusing to stop") {
		t.Fatalf("mismatched PID record error = %v", err)
	}
}

func TestRestoreManagedTunnelsOnStartupRestartsSSH(t *testing.T) {
	binDir := t.TempDir()
	sshPath := filepath.Join(binDir, "ssh")
	if err := os.WriteFile(sshPath, []byte("#!/bin/sh\ntrap 'exit 0' TERM\nwhile :; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stateDir := t.TempDir()
	runner := &Runner{}
	runner.storeConfig(Config{StateDir: stateDir})
	plan := model.TunnelPlan{Version: 7, Tunnels: []model.Tunnel{{ID: 7, Name: "restore", Type: model.TunnelTypeSSH, TargetEndpoint: "203.0.113.7", TargetPort: 22, ConfigJSON: `{"user":"restore","key_path":"/tmp/test-key","local_forward":"127.0.0.1:23007:127.0.0.1:33007"}`, Enabled: true}}}
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, tunnelsCurrent), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runner.restoreManagedTunnelsOnStartup(); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(stateDir, tunnelsDir, "ssh-7.pid")
	if _, err := os.Stat(pidPath); err != nil {
		t.Fatalf("restored SSH PID file: %v", err)
	}
	if err := stopManagedProcess(pidPath); err != nil {
		t.Fatal(err)
	}
}

func TestWaitForWireGuardHandshakeRequiresNonzeroTimestamp(t *testing.T) {
	binDir := t.TempDir()
	wgPath := filepath.Join(binDir, "wg")
	if err := os.WriteFile(wgPath, []byte("#!/bin/sh\nprintf 'peer-key\\t1784224082\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := waitForWireGuardHandshake("obw1", "172.16.1.2/32", time.Second); err != nil {
		t.Fatal(err)
	}
	if err := waitForWireGuardHandshake("obw1", "not-an-ip", time.Second); err == nil {
		t.Fatal("invalid peer address must fail")
	}
}

func TestSetManagedSSHPasswordHashUsesNonLockedInvalidHash(t *testing.T) {
	binDir := t.TempDir()
	capture := filepath.Join(t.TempDir(), "input")
	chpasswd := filepath.Join(binDir, "chpasswd")
	if err := os.WriteFile(chpasswd, []byte("#!/bin/sh\ncat > \"$CAPTURE\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPTURE", capture)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := setManagedSSHPasswordHash(managedSSHUser); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != managedSSHUser+":x\n" {
		t.Fatalf("chpasswd input = %q", b)
	}
}

func TestManagedSSHServerPortRequiresExclusiveOwnership(t *testing.T) {
	sshListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshListener.Close()
	go func() {
		conn, acceptErr := sshListener.Accept()
		if acceptErr == nil {
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_test\r\n"))
			_ = conn.Close()
		}
	}()
	sshPort := sshListener.Addr().(*net.TCPAddr).Port
	if err := managedSSHServerPortAvailable(sshPort); err == nil || !strings.Contains(err.Error(), "已被其他进程占用") {
		t.Fatalf("SSH listener must not be reused: %v", err)
	}

	nonSSHListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer nonSSHListener.Close()
	go func() {
		conn, acceptErr := nonSSHListener.Accept()
		if acceptErr == nil {
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
			_ = conn.Close()
		}
	}()
	nonSSHPort := nonSSHListener.Addr().(*net.TCPAddr).Port
	if err := managedSSHServerPortAvailable(nonSSHPort); err == nil || !strings.Contains(err.Error(), "已被其他进程占用") {
		t.Fatalf("non-SSH listener must be rejected: %v", err)
	}

	available, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	availablePort := available.Addr().(*net.TCPAddr).Port
	_ = available.Close()
	if err := managedSSHServerPortAvailable(availablePort); err != nil {
		t.Fatalf("unused port probe error=%v", err)
	}
}

func TestManagedSSHServerPortValidationIgnoresClientTunnels(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	tunnels := []model.Tunnel{{
		Type:       model.TunnelTypeSSH,
		ConfigJSON: fmt.Sprintf(`{"managed_pair":false,"role":"client","server_port":%d}`, port),
	}}
	if err := validateManagedSSHServerPortsAvailable(tunnels); err != nil {
		t.Fatalf("manual SSH client tunnel was treated as a managed server: %v", err)
	}
}

// installFakeSSHDBinary places a fake sshd on PATH so the managed symlink
// resolution can be exercised without a real OpenSSH installation.
func installFakeSSHDBinary(t *testing.T, script string) string {
	t.Helper()
	binDir := t.TempDir()
	sshdPath := filepath.Join(binDir, "sshd")
	if err := os.WriteFile(sshdPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return binDir
}

func TestManagedSSHExecPathRunsThroughOboardSSHSymlink(t *testing.T) {
	binDir := installFakeSSHDBinary(t, "#!/bin/sh\nexit 0\n")
	sshdPath := filepath.Join(binDir, "sshd")
	dir := t.TempDir()
	linkPath, err := managedSSHExecPath(dir, managedSSHProcessName)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(linkPath) != managedSSHProcessName {
		t.Fatalf("exec path base = %q, want %q", filepath.Base(linkPath), managedSSHProcessName)
	}
	if resolved, err := os.Readlink(linkPath); err != nil || resolved != sshdPath {
		t.Fatalf("symlink = %q (%v), want %q", resolved, err, sshdPath)
	}
	// A second call with the same host binary is idempotent.
	if again, err := managedSSHExecPath(dir, managedSSHProcessName); err != nil || again != linkPath {
		t.Fatalf("idempotent exec path = %q (%v)", again, err)
	}
}

func TestManagedSSHExecPathFollowsHostSSHDMove(t *testing.T) {
	firstDir := t.TempDir()
	firstPath := filepath.Join(firstDir, "sshd")
	if err := os.WriteFile(firstPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", firstDir+string(os.PathListSeparator)+t.TempDir())
	dir := t.TempDir()
	if _, err := managedSSHExecPath(dir, managedSSHProcessName); err != nil {
		t.Fatal(err)
	}
	secondDir := t.TempDir()
	secondPath := filepath.Join(secondDir, "sshd")
	if err := os.Rename(firstPath, secondPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", secondDir+string(os.PathListSeparator)+t.TempDir())
	linkPath, err := managedSSHExecPath(dir, managedSSHProcessName)
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := os.Readlink(linkPath); err != nil || resolved != secondPath {
		t.Fatalf("symlink = %q (%v), want %q", resolved, err, secondPath)
	}
}

func TestManagedSSHExecPathRefusesUnexpectedRegularFile(t *testing.T) {
	installFakeSSHDBinary(t, "#!/bin/sh\nexit 0\n")
	dir := t.TempDir()
	linkPath := filepath.Join(dir, managedSSHProcessName)
	if err := os.WriteFile(linkPath, []byte("#!/bin/sh\nexit 42\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := managedSSHExecPath(dir, managedSSHProcessName)
	if err != nil {
		t.Fatalf("regular file must be replaced by the symlink: %v", err)
	}
	if _, err := os.Readlink(got); err != nil {
		t.Fatalf("exec path is not a symlink: %v", err)
	}
}

func TestManagedSSHExecPathRequiresHostBinary(t *testing.T) {
	if sshServerBinary() != "" {
		t.Skip("host provides a fixed-path sshd that cannot be hidden for this test")
	}
	emptyDir := t.TempDir()
	t.Setenv("PATH", emptyDir)
	if _, err := managedSSHExecPath(t.TempDir(), managedSSHProcessName); err == nil || !strings.Contains(err.Error(), "sshd is unavailable") {
		t.Fatalf("error = %v, want sshd unavailable", err)
	}
}

// A host sshd whose `sshd -T` dump reports sshdsessionpath/sshdauthpath must
// get OBoard-named symlinks so the per-connection re-exec processes are also
// identifiable. A host without the directives must get none.
func TestManagedSSHSessionBinaryCreatesNamedSymlinkWhenDirectiveExists(t *testing.T) {
	binDir := t.TempDir()
	helperPath := filepath.Join(binDir, "sshd-session")
	if err := os.WriteFile(helperPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then echo 'port 22\\nsshdsessionpath " + helperPath + "'; exit 0; fi\nexit 0\n"
	installFakeSSHDBinary(t, script)
	dir := t.TempDir()
	linkPath := managedSSHSessionBinary(dir, "sshdsessionpath", managedSSHProcessName+"-session")
	if linkPath == "" {
		t.Fatal("session symlink must be created when the directive is reported")
	}
	if resolved, err := os.Readlink(linkPath); err != nil || resolved != helperPath {
		t.Fatalf("symlink = %q (%v), want %q", resolved, err, helperPath)
	}
}

func TestManagedSSHSessionBinarySkipsUnknownDirective(t *testing.T) {
	installFakeSSHDBinary(t, "#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then echo 'port 22'; exit 0; fi\nexit 0\n")
	dir := t.TempDir()
	if got := managedSSHSessionBinary(dir, "sshdauthpath", managedSSHProcessName+"-auth"); got != "" {
		t.Fatalf("auth symlink = %q, want none without the directive", got)
	}
	if _, err := os.Stat(filepath.Join(dir, managedSSHProcessName+"-auth")); !os.IsNotExist(err) {
		t.Fatalf("no symlink must be left behind: %v", err)
	}
}

// The generated config must carry the OBoard identity end to end: the
// listener is started through the oboard-sshd symlink, and on OpenSSH
// 9.8+/10.0+ hosts the per-connection re-exec binaries are redirected through
// OBoard-named symlinks. The fake sshd reports a sshdsessionpath directive so
// the config rendering can be asserted without a real daemon.
func TestManagedSSHServerConfigUsesOboardProcessIdentity(t *testing.T) {
	binDir := t.TempDir()
	dir := t.TempDir()
	helperPath := filepath.Join(binDir, "sshd-session")
	if err := os.WriteFile(helperPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sshdScript := "#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then echo 'port 22\nsshdsessionpath " + helperPath + "'; exit 0; fi\nexit 0\n"
	installFakeSSHDBinary(t, sshdScript)
	runner := New(Config{})
	config, err := runner.managedSSHServerConfig(dir, 2222, filepath.Join(dir, "sshd-host-ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	// The listener symlink must exist and point at the host sshd.
	listenerLink := filepath.Join(dir, managedSSHProcessName)
	resolved, err := os.Readlink(listenerLink)
	if err != nil {
		t.Fatalf("listener symlink missing: %v", err)
	}
	if filepath.Base(resolved) != "sshd" {
		t.Fatalf("listener symlink = %q, want the host sshd", resolved)
	}
	// The per-connection helper must be redirected through an OBoard-named
	// symlink in the generated config.
	sessionLink := filepath.Join(dir, managedSSHProcessName+"-session")
	if resolved, err := os.Readlink(sessionLink); err != nil || resolved != helperPath {
		t.Fatalf("session symlink = %q (%v), want %q", resolved, err, helperPath)
	}
	if !strings.Contains(config, "SshdSessionPath "+sessionLink+"\n") {
		t.Fatalf("generated config missing SshdSessionPath:\n%s", config)
	}
	if strings.Contains(config, "SshdAuthPath") {
		t.Fatalf("SshdAuthPath emitted for a host sshd without the directive:\n%s", config)
	}
}

// On an sshd without sshdsessionpath (OpenSSH <= 9.7) the config must not
// carry any re-exec directive: that sshd re-execs argv[0], which is already
// the oboard-sshd symlink, and an unknown directive would fail `sshd -t`.
func TestManagedSSHServerConfigOmitsDirectivesOnLegacySSHD(t *testing.T) {
	installFakeSSHDBinary(t, "#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then echo 'port 22'; exit 0; fi\nexit 0\n")
	dir := t.TempDir()
	runner := New(Config{})
	config, err := runner.managedSSHServerConfig(dir, 2222, filepath.Join(dir, "sshd-host-ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(config, "SshdSessionPath") || strings.Contains(config, "SshdAuthPath") {
		t.Fatalf("legacy sshd config must not carry re-exec directives:\n%s", config)
	}
	if _, err := os.Stat(filepath.Join(dir, managedSSHProcessName+"-session")); !os.IsNotExist(err) {
		t.Fatalf("no session symlink must be left behind: %v", err)
	}
}

func installFakeWireGuardTools(t *testing.T, logPath string) string {
	t.Helper()
	binDir := t.TempDir()
	writeScript := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeScript("wg", "#!/bin/sh\nprintf 'peer-key\\t1784224082\\n'\n")
	writeScript("wg-quick", fmt.Sprintf("#!/bin/sh\nprintf 'wg-quick %%s %%s\\n' \"$1\" \"$2\" >> %q\nexit 0\n", logPath))
	writeScript("ip", "#!/bin/sh\nexit 0\n")
	t.Setenv("PATH", binDir)
	return binDir
}

func sampleWireGuardSenderTunnel(mtu int) model.Tunnel {
	cfg := map[string]any{
		"private_key":          "src-priv-key",
		"peer_public_key":      "dst-pub-key",
		"allowed_ips":          []string{"172.18.23.250/32"},
		"persistent_keepalive": 25,
	}
	if mtu > 0 {
		cfg["mtu"] = mtu
	}
	b, _ := json.Marshal(cfg)
	return model.Tunnel{
		ID:             10,
		Name:           "sh-to-tyo",
		SourceServerID: 1,
		TargetServerID: 2,
		Type:           model.TunnelTypeWireGuard,
		LocalAddress:   "172.18.23.249/30",
		PeerAddress:    "172.18.23.250/32",
		TargetEndpoint: "203.0.113.20",
		TargetPort:     51820,
		ConfigJSON:     string(b),
		Enabled:        true,
	}
}

func sampleWireGuardReceiverTunnel(mtu int) model.Tunnel {
	cfg := map[string]any{
		"private_key":          "dst-priv-key",
		"peer_public_key":      "src-pub-key",
		"allowed_ips":          []string{"172.18.23.249/32"},
		"persistent_keepalive": 25,
	}
	if mtu > 0 {
		cfg["mtu"] = mtu
	}
	b, _ := json.Marshal(cfg)
	return model.Tunnel{
		ID:             10,
		Name:           "sh-to-tyo",
		SourceServerID: 2,
		TargetServerID: 1,
		Type:           model.TunnelTypeWireGuard,
		LocalAddress:   "172.18.23.250/30",
		PeerAddress:    "172.18.23.249/32",
		ListenPort:     51820,
		ConfigJSON:     string(b),
		Enabled:        true,
	}
}

func TestRenderWireGuardTunnelConfigAlwaysWritesExplicitMTU(t *testing.T) {
	// Receiver without Endpoint or explicit MTU (the NB TYO Jumbo-NIC case)
	// must still persist MTU = 1420 inside [Interface].
	receiverText, receiverMTU, err := renderWireGuardTunnelConfig(sampleWireGuardReceiverTunnel(0))
	if err != nil {
		t.Fatal(err)
	}
	if receiverMTU != 1420 {
		t.Fatalf("receiver default MTU = %d, want 1420", receiverMTU)
	}
	if !strings.Contains(receiverText, "[Interface]\nPrivateKey = dst-priv-key\nAddress = 172.18.23.250/30\nListenPort = 51820\nMTU = 1420\n") {
		t.Fatalf("receiver config missing explicit MTU = 1420:\n%s", receiverText)
	}
	if strings.Contains(receiverText, "Endpoint =") {
		t.Fatalf("passive receiver must not invent Endpoint:\n%s", receiverText)
	}

	// Explicit custom MTU propagates verbatim into [Interface].
	senderText, senderMTU, err := renderWireGuardTunnelConfig(sampleWireGuardSenderTunnel(1380))
	if err != nil {
		t.Fatal(err)
	}
	if senderMTU != 1380 || !strings.Contains(senderText, "MTU = 1380\n") {
		t.Fatalf("sender config MTU = %d:\n%s", senderMTU, senderText)
	}
}

func TestTunnelDesiredStateIDIncludesMTUAndIgnoresVerifyTargets(t *testing.T) {
	plan1420 := model.TunnelPlan{Version: 1, Tunnels: []model.Tunnel{sampleWireGuardSenderTunnel(1420)}}
	plan1380 := model.TunnelPlan{Version: 1, Tunnels: []model.Tunnel{sampleWireGuardSenderTunnel(1380)}}
	planWithTargets := model.TunnelPlan{
		Version:       2,
		Tunnels:       []model.Tunnel{sampleWireGuardSenderTunnel(1420)},
		VerifyTargets: []model.TunnelVerifyTarget{{TunnelID: 10, Address: "172.18.23.250", Port: 41234, Network: "tcp"}},
	}
	id1420, err := tunnelDesiredStateID(plan1420)
	if err != nil {
		t.Fatal(err)
	}
	id1380, err := tunnelDesiredStateID(plan1380)
	if err != nil {
		t.Fatal(err)
	}
	idTargets, err := tunnelDesiredStateID(planWithTargets)
	if err != nil {
		t.Fatal(err)
	}
	if id1420 == id1380 {
		t.Fatal("changing WireGuard MTU must change tunnel desired state ID")
	}
	if id1420 != idTargets {
		t.Fatal("verify_targets or version change must not rebuild an unchanged tunnel")
	}
}

func TestPreflightTunnelsWireGuardMissingBinariesNeverRunsAptGet(t *testing.T) {
	binDir := t.TempDir()
	aptMarker := filepath.Join(t.TempDir(), "apt-called")
	if err := os.WriteFile(filepath.Join(binDir, "apt-get"), []byte("#!/bin/sh\ntouch "+aptMarker+"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	runner := New(Config{StateDir: t.TempDir()})
	runner.wireGuardKernelCheck = func() (string, error) { return "test", nil }
	_, err := runner.preflightTunnels([]model.Tunnel{sampleWireGuardSenderTunnel(1420)})
	if err == nil {
		t.Fatal("expected preflight error when wg/wg-quick are missing")
	}
	if !strings.Contains(err.Error(), "wg") || !strings.Contains(err.Error(), "wg-quick") || !strings.Contains(err.Error(), "手动") {
		t.Fatalf("preflight error must name missing commands and manual install guidance: %v", err)
	}
	if _, statErr := os.Stat(aptMarker); !os.IsNotExist(statErr) {
		t.Fatal("Agent invoked apt-get instead of failing fast in preflight")
	}
}

func TestPreflightTunnelsWireGuardMissingKernelSupportFailsClearly(t *testing.T) {
	installFakeWireGuardTools(t, filepath.Join(t.TempDir(), "wg.log"))
	runner := New(Config{StateDir: t.TempDir()})
	runner.wireGuardKernelCheck = func() (string, error) {
		return "", errors.New("RTNETLINK answers: Operation not supported")
	}
	summary, err := runner.preflightTunnels([]model.Tunnel{sampleWireGuardSenderTunnel(1420)})
	if err == nil || !strings.Contains(err.Error(), "Operation not supported") {
		t.Fatalf("expected kernel support error, got %v", err)
	}
	if supported, _ := summary["wireguard_kernel"].(bool); supported {
		t.Fatalf("summary reported wireguard_kernel=true: %#v", summary)
	}
}

func TestWireGuardTunnelsCurrentDetectsRuntimeMTUDrift(t *testing.T) {
	stateDir := t.TempDir()
	installFakeWireGuardTools(t, filepath.Join(t.TempDir(), "wg.log"))
	runner := New(Config{StateDir: stateDir})
	runner.wireGuardKernelCheck = func() (string, error) { return "test", nil }
	tunnel := sampleWireGuardReceiverTunnel(1420)
	dir := runner.stateDirPath(tunnelsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rendered, _, err := renderWireGuardTunnelConfig(tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.writeTunnelArtifact(dir, "obw10.conf", []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	// Drifted runtime MTU (8920 instead of 1420) must be detected as not current.
	runner.wireGuardInterfaceCheck = func(iface string, expectedMTU int) (int, error) {
		return 8920, fmt.Errorf("mtu mismatch %d != %d", 8920, expectedMTU)
	}
	if runner.wireGuardTunnelsCurrent([]model.Tunnel{tunnel}) {
		t.Fatal("expected drifted runtime MTU to trigger tunnel reconciliation")
	}
	runner.wireGuardInterfaceCheck = func(iface string, expectedMTU int) (int, error) {
		return expectedMTU, nil
	}
	if !runner.wireGuardTunnelsCurrent([]model.Tunnel{tunnel}) {
		t.Fatal("matching config and runtime MTU should be reported current")
	}
}

func TestDeploymentWireGuardPreflightFailureLeavesOldCoreConfigUntouched(t *testing.T) {
	stateDir := t.TempDir()
	oldConfig := `{"log":{"level":"warn"},"outbounds":[{"type":"direct","tag":"direct"}]}`
	newConfig := `{"log":{"level":"info"},"outbounds":[{"type":"oproto","tag":"path-1","server":"172.18.23.250","server_port":41234}]}`
	if err := os.WriteFile(filepath.Join(stateDir, singBoxConfigFile), []byte(oldConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	restarts := 0
	runner := New(Config{StateDir: stateDir, TimeSyncCommand: "none", ReloadCommand: "none", RestartCommand: "none"})
	runner.wireGuardKernelCheck = func() (string, error) { return "test", nil }
	runner.coreRestartCommand = func() error { restarts++; return nil }

	status, raw := runner.executeDeploymentTask(model.DeploymentTaskPayload{
		Version:       101,
		Config:        model.ApplyCoreConfigTaskPayload{Config: newConfig},
		ConfigChanged: true,
		Tunnels:       model.TunnelPlan{Version: 101, Tunnels: []model.Tunnel{sampleWireGuardSenderTunnel(1420)}},
	})
	if status != "failed" {
		t.Fatalf("status = %q, want failed: %s", status, raw)
	}
	if restarts != 0 {
		t.Fatalf("core restarted %d times after preflight failure", restarts)
	}
	gotConfig, err := os.ReadFile(filepath.Join(stateDir, singBoxConfigFile))
	if err != nil || string(gotConfig) != oldConfig {
		t.Fatalf("sing-box.json was mutated on preflight failure: %s (err=%v)", gotConfig, err)
	}
	var resp struct {
		Error string                 `json:"error"`
		Steps []deploymentStepResult `json:"steps"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Steps) != 1 || resp.Steps[0].Key != "tunnel_preflight" || resp.Steps[0].Status != "failed" {
		t.Fatalf("unexpected steps after preflight failure: %#v", resp.Steps)
	}
	if !strings.Contains(resp.Error, "wg") || !strings.Contains(resp.Error, "手动") {
		t.Fatalf("top-level error missing manual install guidance: %q", resp.Error)
	}
}

func TestDeploymentWireGuardVerifiesHandshakeRouteAndPeerPortBeforeSwitchingCore(t *testing.T) {
	stateDir := t.TempDir()
	wgLog := filepath.Join(t.TempDir(), "wg.log")
	installFakeWireGuardTools(t, wgLog)

	oldConfig := `{"log":{"level":"warn"}}`
	newConfig := `{"log":{"level":"info"}}`
	if err := os.WriteFile(filepath.Join(stateDir, singBoxConfigFile), []byte(oldConfig), 0o600); err != nil {
		t.Fatal(err)
	}

	var events []string
	runner := New(Config{StateDir: stateDir, TimeSyncCommand: "none", ReloadCommand: "none", RestartCommand: "none"})
	runner.tunnelVerifyTimeout = 2 * time.Second
	runner.wireGuardKernelCheck = func() (string, error) {
		events = append(events, "preflight_kernel")
		return "test", nil
	}
	runner.wireGuardInterfaceCheck = func(iface string, expectedMTU int) (int, error) {
		events = append(events, fmt.Sprintf("iface:%s:%d", iface, expectedMTU))
		return expectedMTU, nil
	}
	runner.wireGuardRouteCheck = func(iface string, peer netip.Addr) (string, error) {
		events = append(events, fmt.Sprintf("route:%s->%s", peer.String(), iface))
		return iface, nil
	}
	runner.wireGuardHandshakeWait = func(iface, peerAddress string, timeout time.Duration, freshOnly bool) error {
		events = append(events, "handshake:"+iface)
		return nil
	}
	runner.tunnelVerifyPortDial = func(network, address string, timeout time.Duration) error {
		events = append(events, "peer_port:"+address)
		return nil
	}
	runner.coreRestartCommand = func() error {
		events = append(events, "core_switch")
		return nil
	}

	status, raw := runner.executeDeploymentTask(model.DeploymentTaskPayload{
		Version:       102,
		Config:        model.ApplyCoreConfigTaskPayload{Config: newConfig},
		ConfigChanged: true,
		Tunnels: model.TunnelPlan{
			Version:       102,
			Tunnels:       []model.Tunnel{sampleWireGuardSenderTunnel(1420)},
			VerifyTargets: []model.TunnelVerifyTarget{{TunnelID: 10, Address: "172.18.23.250", Port: 41234, Network: "tcp", Protocol: "oproto"}},
		},
	})
	if status != "succeeded" {
		t.Fatalf("status = %q, want succeeded: %s", status, raw)
	}
	confBytes, err := os.ReadFile(filepath.Join(stateDir, tunnelsDir, "obw10.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(confBytes), "MTU = 1420\n") {
		t.Fatalf("obw10.conf missing persistent MTU = 1420:\n%s", confBytes)
	}
	indexOf := func(want string) int {
		for idx, item := range events {
			if item == want {
				return idx
			}
		}
		return -1
	}
	for _, required := range []string{"preflight_kernel", "iface:obw10:1420", "route:172.18.23.250->obw10", "handshake:obw10", "peer_port:172.18.23.250:41234", "core_switch"} {
		if indexOf(required) < 0 {
			t.Fatalf("missing event %q in sequence %v", required, events)
		}
	}
	if !(indexOf("preflight_kernel") < indexOf("iface:obw10:1420") &&
		indexOf("iface:obw10:1420") < indexOf("route:172.18.23.250->obw10") &&
		indexOf("route:172.18.23.250->obw10") < indexOf("handshake:obw10") &&
		indexOf("handshake:obw10") < indexOf("peer_port:172.18.23.250:41234") &&
		indexOf("peer_port:172.18.23.250:41234") < indexOf("core_switch")) {
		t.Fatalf("wrong execution order (must verify handshake, route, peer port BEFORE switching core): %v", events)
	}
}

func TestDeploymentWireGuardVerifyFailureKeepsOldConfigAndRollsBackTunnel(t *testing.T) {
	cases := []struct {
		name      string
		routeErr  error
		portErr   error
		wantError string
	}{
		{name: "wrong_route_default_gateway", routeErr: errors.New("经由 eth0 而非 WireGuard 接口 obw10"), wantError: "eth0"},
		{name: "peer_service_unreachable", portErr: errors.New("connection refused"), wantError: "172.18.23.250:41234"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			wgLog := filepath.Join(t.TempDir(), "wg.log")
			installFakeWireGuardTools(t, wgLog)
			oldConfig := `{"log":{"level":"warn"},"outbounds":[{"type":"direct","tag":"direct"}]}`
			newConfig := `{"log":{"level":"info"},"outbounds":[{"type":"oproto","tag":"path-1","server":"172.18.23.250","server_port":41234}]}`
			if err := os.WriteFile(filepath.Join(stateDir, singBoxConfigFile), []byte(oldConfig), 0o600); err != nil {
				t.Fatal(err)
			}
			coreSwitched := false
			runner := New(Config{StateDir: stateDir, TimeSyncCommand: "none", ReloadCommand: "none", RestartCommand: "none"})
			runner.tunnelVerifyTimeout = 300 * time.Millisecond
			runner.wireGuardKernelCheck = func() (string, error) { return "test", nil }
			runner.wireGuardInterfaceCheck = func(iface string, expectedMTU int) (int, error) { return expectedMTU, nil }
			runner.wireGuardRouteCheck = func(iface string, peer netip.Addr) (string, error) {
				if tc.routeErr != nil {
					return "eth0", tc.routeErr
				}
				return iface, nil
			}
			runner.wireGuardHandshakeWait = func(iface, peerAddress string, timeout time.Duration, freshOnly bool) error { return nil }
			runner.tunnelVerifyPortDial = func(network, address string, timeout time.Duration) error { return tc.portErr }
			runner.coreRestartCommand = func() error { coreSwitched = true; return nil }

			status, raw := runner.executeDeploymentTask(model.DeploymentTaskPayload{
				Version:       103,
				Config:        model.ApplyCoreConfigTaskPayload{Config: newConfig},
				ConfigChanged: true,
				Tunnels: model.TunnelPlan{
					Version:       103,
					Tunnels:       []model.Tunnel{sampleWireGuardSenderTunnel(1420)},
					VerifyTargets: []model.TunnelVerifyTarget{{TunnelID: 10, Address: "172.18.23.250", Port: 41234, Network: "tcp"}},
				},
			})
			if status != "failed" {
				t.Fatalf("status = %q, want failed: %s", status, raw)
			}
			if coreSwitched {
				t.Fatal("core config switched despite failed tunnel verification")
			}
			gotConfig, err := os.ReadFile(filepath.Join(stateDir, singBoxConfigFile))
			if err != nil || string(gotConfig) != oldConfig {
				t.Fatalf("sing-box.json was altered on tunnel verify failure: %s (err=%v)", gotConfig, err)
			}
			// Rolled-back tunnel config and state must be cleaned up.
			if _, statErr := os.Stat(filepath.Join(stateDir, tunnelsDir, "obw10.conf")); !os.IsNotExist(statErr) {
				t.Fatalf("failed tunnel obw10.conf was not removed on rollback: %v", statErr)
			}
			if _, statErr := os.Stat(filepath.Join(stateDir, tunnelsCurrent)); !os.IsNotExist(statErr) {
				t.Fatalf("failed tunnels.json was not removed on rollback: %v", statErr)
			}
			var resp struct {
				Error      string `json:"error"`
				RolledBack bool   `json:"rolled_back"`
			}
			if err := json.Unmarshal([]byte(raw), &resp); err != nil {
				t.Fatal(err)
			}
			if !resp.RolledBack || !strings.Contains(resp.Error, tc.wantError) {
				t.Fatalf("response = %+v, want rolled_back=true and error containing %q", resp, tc.wantError)
			}
		})
	}
}

func TestDeploymentPostSwitchFailureRollsBackCoreConfigAndTunnels(t *testing.T) {
	stateDir := t.TempDir()
	wgLog := filepath.Join(t.TempDir(), "wg.log")
	installFakeWireGuardTools(t, wgLog)

	oldConfig := `{"log":{"level":"warn"}}`
	newConfig := `{"log":{"level":"info"}}`
	if err := os.WriteFile(filepath.Join(stateDir, singBoxConfigFile), []byte(oldConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	restarts := 0
	runner := New(Config{StateDir: stateDir, TimeSyncCommand: "none", ReloadCommand: "none", RestartCommand: "none"})
	runner.tunnelVerifyTimeout = time.Second
	runner.wireGuardKernelCheck = func() (string, error) { return "test", nil }
	runner.wireGuardInterfaceCheck = func(iface string, expectedMTU int) (int, error) { return expectedMTU, nil }
	runner.wireGuardRouteCheck = func(iface string, peer netip.Addr) (string, error) { return iface, nil }
	runner.wireGuardHandshakeWait = func(iface, peerAddress string, timeout time.Duration, freshOnly bool) error { return nil }
	runner.tunnelVerifyPortDial = func(network, address string, timeout time.Duration) error { return nil }
	runner.coreRestartCommand = func() error { restarts++; return nil }

	status, raw := runner.executeDeploymentTask(model.DeploymentTaskPayload{
		Version:       104,
		Config:        model.ApplyCoreConfigTaskPayload{Config: newConfig},
		ConfigChanged: true,
		Tunnels: model.TunnelPlan{
			Version:       104,
			Tunnels:       []model.Tunnel{sampleWireGuardSenderTunnel(1420)},
			VerifyTargets: []model.TunnelVerifyTarget{{TunnelID: 10, Address: "172.18.23.250", Port: 41234, Network: "tcp"}},
		},
		PortForwards: model.PortForwardPlan{
			Version: 104,
			Rules:   []model.PortForward{{ID: 1, Name: "bad", Backend: model.ForwardBackend("unsupported"), Enabled: true}},
		},
	})
	if status != "failed" {
		t.Fatalf("status = %q, want failed: %s", status, raw)
	}
	// Core restarted once for newConfig and once to restore oldConfig.
	if restarts != 2 {
		t.Fatalf("core restarts = %d, want 2 (apply + rollback)", restarts)
	}
	gotConfig, err := os.ReadFile(filepath.Join(stateDir, singBoxConfigFile))
	if err != nil || string(gotConfig) != oldConfig {
		t.Fatalf("sing-box.json was not rolled back to oldConfig: got=%s err=%v", gotConfig, err)
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, tunnelsDir, "obw10.conf")); !os.IsNotExist(statErr) {
		t.Fatalf("obw10.conf was not removed during rollback: %v", statErr)
	}
	var resp struct {
		RolledBack bool                   `json:"rolled_back"`
		Steps      []deploymentStepResult `json:"steps"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.RolledBack {
		t.Fatalf("expected rolled_back=true: %s", raw)
	}
	foundRollback := false
	for _, step := range resp.Steps {
		if step.Key == "rollback" && step.Status == "succeeded" {
			foundRollback = true
		}
	}
	if !foundRollback {
		t.Fatalf("rollback step missing from result: %#v", resp.Steps)
	}
}

func TestDeploymentRollbackFailureReportsRollbackFailedStatus(t *testing.T) {
	stateDir := t.TempDir()
	oldConfig := `{"log":{"level":"warn"}}`
	newConfig := `{"log":{"level":"info"}}`
	if err := os.WriteFile(filepath.Join(stateDir, singBoxConfigFile), []byte(oldConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	restarts := 0
	runner := New(Config{StateDir: stateDir, TimeSyncCommand: "none", ReloadCommand: "none", RestartCommand: "none"})
	runner.coreRestartCommand = func() error {
		restarts++
		if restarts == 2 {
			return errors.New("systemd failed to restart previous core")
		}
		return nil
	}

	status, raw := runner.executeDeploymentTask(model.DeploymentTaskPayload{
		Version:       105,
		Config:        model.ApplyCoreConfigTaskPayload{Config: newConfig},
		ConfigChanged: true,
		PortForwards: model.PortForwardPlan{
			Version: 105,
			Rules:   []model.PortForward{{ID: 1, Name: "bad", Backend: model.ForwardBackend("unsupported"), Enabled: true}},
		},
	})
	if status != "rollback_failed" {
		t.Fatalf("status = %q, want rollback_failed: %s", status, raw)
	}
	if !strings.Contains(raw, "rollback_error") || !strings.Contains(raw, "systemd failed to restart previous core") {
		t.Fatalf("rollback_failed payload missing rollback_error details: %s", raw)
	}
}

func TestDeploymentPassiveWireGuardReceiverVerifiesInterfaceMTUAndRouteWithoutDeadlock(t *testing.T) {
	stateDir := t.TempDir()
	wgLog := filepath.Join(t.TempDir(), "wg.log")
	installFakeWireGuardTools(t, wgLog)

	handshakeCalled := false
	runner := New(Config{StateDir: stateDir, TimeSyncCommand: "none", ReloadCommand: "none", RestartCommand: "none"})
	runner.wireGuardKernelCheck = func() (string, error) { return "test", nil }
	runner.wireGuardInterfaceCheck = func(iface string, expectedMTU int) (int, error) {
		if expectedMTU != 1420 {
			return 0, fmt.Errorf("unexpected expectedMTU=%d", expectedMTU)
		}
		return 1420, nil
	}
	runner.wireGuardRouteCheck = func(iface string, peer netip.Addr) (string, error) { return iface, nil }
	runner.wireGuardHandshakeWait = func(iface, peerAddress string, timeout time.Duration, freshOnly bool) error {
		handshakeCalled = true
		return errors.New("receiver must not block waiting for peer handshake before opening listener")
	}

	status, raw := runner.executeDeploymentTask(model.DeploymentTaskPayload{
		Version:       106,
		Config:        model.ApplyCoreConfigTaskPayload{Config: `{"log":{"level":"warn"}}`},
		ConfigChanged: true,
		Tunnels:       model.TunnelPlan{Version: 106, Tunnels: []model.Tunnel{sampleWireGuardReceiverTunnel(0)}},
	})
	if status != "succeeded" {
		t.Fatalf("passive receiver deployment failed: status=%q raw=%s", status, raw)
	}
	if handshakeCalled {
		t.Fatal("passive receiver waited for handshake instead of opening listener")
	}
	confBytes, err := os.ReadFile(filepath.Join(stateDir, tunnelsDir, "obw10.conf"))
	if err != nil || !strings.Contains(string(confBytes), "MTU = 1420\n") {
		t.Fatalf("receiver obw10.conf missing MTU = 1420: %s (err=%v)", confBytes, err)
	}
}
