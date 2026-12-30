package agent

import (
	"bytes"
	"context"
	"errors"
	"github.com/OboardProject/oboard-agent/internal/model"
	"github.com/OboardProject/oboard-agent/internal/securefile"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const qgaConfig = "/etc/qemu/qemu-ga.conf"
const qgaUnit = "qemu-guest-agent.service"

var qgaVersion = regexp.MustCompile(`\b[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,5})?\b`)

func qgaCmd(ctx context.Context, bin string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, bin, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	b, err := cmd.Output()
	return strings.TrimSpace(string(b)), err
}
func qgaBin() string {
	for _, path := range []string{"/usr/bin/qemu-ga", "/usr/sbin/qemu-ga"} {
		if trustedQGA(path, false) {
			return path
		}
	}
	return ""
}
func trustedQGA(path string, dir bool) bool {
	f, err := os.Lstat(path)
	if err != nil {
		return false
	}
	st, ok := f.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && f.Mode().Perm()&0022 == 0 && (dir && f.IsDir() || !dir && f.Mode().IsRegular() && st.Nlink == 1)
}
func qgaPID(ctx context.Context, bin string) string {
	pid, err := qgaCmd(ctx, "systemctl", "show", "-p", "MainPID", "--value", qgaUnit)
	if n, e := strconv.Atoi(pid); err != nil || e != nil || n <= 1 {
		return ""
	}
	if exe, _ := os.Readlink("/proc/" + pid + "/exe"); exe != bin {
		return ""
	}
	return pid
}
func qgaDefaultProcess(pid, bin string) bool {
	if pid == "" {
		return false
	}
	args, err := os.ReadFile("/proc/" + pid + "/cmdline")
	if err != nil || string(args) != bin+"\x00" {
		return false
	}
	env, err := os.ReadFile("/proc/" + pid + "/environ")
	return err == nil && !bytes.Contains(env, []byte("QGA_CONF="))
}
func discoverQGA(ctx context.Context, req model.QGARequest) model.QGAStatus {
	s := model.QGAStatus{Service: "missing", Journal: "off", Protection: "observe", Revision: req.Revision, Checked: time.Now().UTC()}
	_, err := os.Stat("/dev/virtio-ports/org.qemu.guest_agent.0")
	s.Channel = err == nil
	bin := qgaBin()
	if bin != "" {
		s.Service = "stopped"
		v, _ := qgaCmd(ctx, bin, "--version")
		s.Version = qgaVersion.FindString(v)
		pid := qgaPID(ctx, bin)
		if pid != "" {
			s.Service = "running"
		} else if _, err := qgaCmd(ctx, "pgrep", "-x", "qemu-ga"); err == nil {
			s.Service = "running"
		} else if _, ok := err.(*exec.ExitError); !ok {
			s.Service = "unknown"
		}
	}
	if req.Policy.Monitor {
		s.Journal = "unavailable"
		if bin != "" {
			if out, e := qgaCmd(ctx, "journalctl", "-q", "-n", "1", "-o", "json", "--output-fields=_BOOT_ID"); e == nil && out != "" {
				s.Journal = "partial"
			}
		}
	}
	if req.Policy.Mode != "observe" {
		s.Protection = "drift"
		if b, e := securefile.Read(qgaConfig, 8192); e == nil && bytes.Equal(b, qgaContent(req.Policy)) && trustedQGA(qgaConfig, false) && qgaDefaultProcess(qgaPID(ctx, bin), bin) && qgaDumpMatches(ctx, bin, req.Policy) {
			s.Protection = "configured"
		}
	} else if b, e := securefile.Read(qgaConfig, 8192); e == nil && bytes.HasPrefix(b, []byte("# OBoard QGA\n")) {
		s.Protection = "drift"
	}
	return s
}
func qgaDumpMatches(ctx context.Context, bin string, p model.QGAPolicy) bool {
	out, err := qgaCmd(ctx, bin, "--dump-conf")
	if err != nil {
		return false
	}
	return matchesQGADump(out, p)
}
func qgaThawed() bool {
	_, err := os.Lstat("/run/qga.state.isfrozen")
	return os.IsNotExist(err)
}
func applyQGAProtection(old, next model.QGAPolicy, save func() error) error {
	before, after := qgaContent(old), qgaContent(next)
	if bytes.Equal(before, after) {
		return save()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	bin := qgaBin()
	if !trustedQGA("/etc/qemu", true) || !trustedQGA("/etc/qemu/oboard-qga.allow", false) {
		return errors.New("qga_local_grant_required")
	}
	pid := qgaPID(ctx, bin)
	if bin == "" || !qgaDefaultProcess(pid, bin) || !qgaThawed() || !qgaDumpMatches(ctx, bin, old) {
		return errors.New("qga_unsupported_or_busy")
	}
	matches := func(data []byte) bool {
		if data == nil {
			_, e := os.Lstat(qgaConfig)
			return os.IsNotExist(e)
		}
		b, e := securefile.Read(qgaConfig, 8192)
		return e == nil && trustedQGA(qgaConfig, false) && bytes.Equal(b, data)
	}
	replace := func(data []byte) error {
		if data == nil {
			return os.Remove(qgaConfig)
		}
		return securefile.Write(qgaConfig, data, 0600, true)
	}
	if !matches(before) || replace(after) != nil {
		return errors.New("qga_config_conflict")
	}
	restarted := false
	if qgaDumpMatches(ctx, bin, next) && qgaThawed() && pid == qgaPID(ctx, bin) {
		restarted = true
		if _, e := qgaCmd(ctx, "systemctl", "try-restart", qgaUnit); e == nil {
			current := qgaPID(ctx, bin)
			if current != pid && qgaDefaultProcess(current, bin) && matches(after) && qgaDumpMatches(ctx, bin, next) && save() == nil {
				return nil
			}
		}
	}
	if !matches(after) || replace(before) != nil {
		return errors.New("qga_rollback_failed")
	}
	if restarted {
		if !qgaThawed() {
			return errors.New("qga_rollback_failed")
		}
		if _, e := qgaCmd(ctx, "systemctl", "restart", qgaUnit); e != nil || !qgaDefaultProcess(qgaPID(ctx, bin), bin) {
			return errors.New("qga_rollback_failed")
		}
	}
	return errors.New("qga_apply_rolled_back")
}
