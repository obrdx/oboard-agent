package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard-agent/internal/model"
)

func TestQGAFollowCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("journalctl fixture requires /bin/sh")
	}
	dir := t.TempDir()
	script := `#!/bin/sh
echo '{"__CURSOR":"ready"}'
exec /bin/sleep 30
`
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	records, stop := startQGAFollow(t.Context(), "", 1)
	defer stop()
	select {
	case rec := <-records:
		if rec.Cursor != "ready" {
			t.Fatal("journal follower exited before reporting readiness")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("journal follower did not start")
	}
	stop()
	select {
	case _, ok := <-records:
		if ok {
			t.Fatal("unexpected journal record after cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("journal follower did not exit on cancellation")
	}
}

func TestQGAEvidence(t *testing.T) {
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, v := range []struct{ msg, risk, reason string }{
		{"guest-ping called", "low", "常规查询"},
		{"guest-file-open called, filepath: /home/u/.bash_history, mode: r", "high", "敏感文件访问"},
		{"guest-file-open called, filepath: /etc/test, mode: w", "high", "写入系统配置"},
		{"guest-file-read failed, handle: 5", "medium", "文件访问"},
		{"guest-exec-status called, pid: 42", "medium", "状态查询"},
		{"guest-set-user-password password=supersecret", "high", "修改账户密码"},
		{"guest-ssh-add-authorized-keys supersecret", "high", "SSH 授权密钥访问或变更"},
		{"guest-new-rpc called", "medium", "未知操作"},
		{"guest-exec called: echo c3VwZXJzZWNyZXQ= | base64 -d", "high", "编码脚本"},
		{"guest-exec called: echo !!! | base64 -d", "high", "程序或脚本执行"},
	} {
		e, ok := parseQGA("cursor", v.msg, ts)
		if !ok || e.Risk != v.risk || e.Reason != v.reason || e.Result == "成功" {
			t.Fatal(v, e)
		}
		if (v.reason == "编码脚本") != (e.SHA256 == qgaHash([]byte("supersecret"))) {
			t.Fatal(e)
		}
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "supersecret") || strings.Contains(string(b), "c3Vw") || strings.Contains(string(b), "/etc/") {
			t.Fatal("leak")
		}
	}
}
func TestQGAAggregation(t *testing.T) {
	var q qgaSpool
	ts := time.Unix(300, 0)
	for i := range 10 {
		e, _ := parseQGA("cursor", "guest-ping called", ts.Add(time.Duration(i)*time.Second))
		q.add(e)
	}
	if len(q.Pending) != 1 || q.Pending[0].Count != 10 {
		t.Fatal(q)
	}
	for range 2048 {
		q.alert("监测中断")
	}
	if len(q.Pending) != 2048 || q.Pending[0].Risk != "high" || q.Dropped != 1 {
		t.Fatal("queue overflow")
	}
}
func TestQGAPolicyBoundaries(t *testing.T) {
	p := model.QGAPolicy{Mode: "recommended"}
	for _, rpc := range []string{"guest-file-open", "guest-exec", "guest-ssh-get-authorized-keys", "guest-set-user-password"} {
		if !slices.Contains(p.RPCs(), rpc) {
			t.Fatal(rpc)
		}
	}
	p.Mode = "readonly"
	if slices.Contains(p.RPCs(), "guest-exec") {
		t.Fatal("exec allowed")
	}
	p.Mode = "custom"
	p.Deny = []string{"password"}
	if p.Valid() {
		t.Fatal("indirect access")
	}
	p.Deny = []string{"exec", "file_read", "file_write"}
	if !p.Valid() {
		t.Fatal("valid custom policy")
	}
	p.Deny = append(p.Deny, "user-command")
	if p.Valid() {
		t.Fatal("unexpected RPC")
	}
	r := New(Config{StateDir: t.TempDir()})
	if status, _ := r.applyQGA(`{"revision":1,"policy":{"mode":"observe"},"command":"id"}`); status != "failed" {
		t.Fatal("unknown field")
	}
}

func TestQGAProtectionConfig(t *testing.T) {
	for _, mode := range []string{"recommended", "readonly", "custom"} {
		p := model.QGAPolicy{Mode: mode}
		if mode == "custom" {
			p.Deny = []string{"exec", "file_read", "file_write", "keys_add"}
		}
		encoded := string(qgaContent(p))
		other := "allow-rpcs="
		if mode == "readonly" {
			other = "block-rpcs="
		}
		if !matchesQGADump(encoded+other, p) || matchesQGADump(encoded+other+"guest-exec", p) || matchesQGADump("unrecognized", p) {
			t.Fatal(mode)
		}
	}
}
func TestQGAPriority(t *testing.T) {
	var q qgaSpool
	for i := range 80 {
		e, _ := parseQGA(string(rune(i)), "guest-file-read called", time.Unix(300, 0))
		q.add(e)
	}
	q.alert("防护策略异常")
	if b := q.batch(time.Now()); len(b) != 64 || b[0].Risk != "high" {
		t.Fatal("high risk blocked behind backlog")
	}
}
