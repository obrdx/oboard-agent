package agent

import (
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestManagedOProtoAgentProcess(t *testing.T) {
	if os.Getenv("OBOARD_TEST_OPROTO_AGENT_PROCESS") != "1" {
		t.Skip("Controller process integration helper")
	}
	state := os.Getenv("OBOARD_TEST_OPROTO_STATE")
	binary := os.Getenv("OBOARD_TEST_OPROTO_KERNEL")
	id, err := strconv.ParseInt(os.Getenv("OBOARD_TEST_OPROTO_NODE"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		ControllerAddr: os.Getenv("OBOARD_TEST_OPROTO_CONTROLLER"), ControllerCertSHA256: os.Getenv("OBOARD_TEST_OPROTO_PIN"),
		AgentID: "oproto-agent-" + strconv.FormatInt(id, 10), AgentToken: os.Getenv("OBOARD_TEST_OPROTO_TOKEN"), ServerID: id,
		StateDir: state, CoreBinary: binary, CoreSocket: filepath.Join(state, "k.sock"), ResourceProfile: "large",
		RestartCommand: "none", ReloadCommand: "none", TimeSyncCommand: "none",
	}
	kernel := &faultKernel{binary: binary, state: state}
	t.Cleanup(func() {
		kernel.mu.Lock()
		defer kernel.mu.Unlock()
		kernel.stop()
	})
	if err := os.WriteFile(filepath.Join(state, "sing-box.json"), []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := kernel.restart(); err != nil {
		t.Fatal(err)
	}
	runner := New(cfg)
	runner.coreRestartCommand = kernel.restart
	ctx, cancel := signal.NotifyContext(t.Context(), os.Interrupt)
	defer cancel()
	for ctx.Err() == nil {
		if err := runner.connect(ctx); err != nil && ctx.Err() == nil {
			t.Logf("AgentLink reconnect: %v", err)
			time.Sleep(100 * time.Millisecond)
		}
	}
}
