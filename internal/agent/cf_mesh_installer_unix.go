//go:build !windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func cfMeshChownRoot(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(path, 0, 0)
}

func cfMeshVerifyKeyringReadableByAptOS(ctx context.Context, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("无法读取公钥文件状态: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("公钥文件不是非空常规文件")
	}
	perm := info.Mode().Perm()
	if perm&0o004 == 0 || perm&0o022 != 0 {
		return fmt.Errorf("公钥文件权限不符合 0644 要求（当前 %04o）", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("无法读取公钥目录状态: %w", err)
	}
	if dirInfo.Mode().Perm()&0o005 != 0o005 {
		return fmt.Errorf("公钥目录权限不允许 _apt 遍历（当前 %04o）", dirInfo.Mode().Perm())
	}
	if os.Geteuid() == 0 {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			if st.Uid != 0 || st.Gid != 0 {
				return fmt.Errorf("公钥文件属主不是 root:root（当前 %d:%d）", st.Uid, st.Gid)
			}
		}
		if aptUser, lookupErr := user.Lookup("_apt"); lookupErr == nil {
			uid, uidErr := strconv.ParseUint(aptUser.Uid, 10, 32)
			gid, gidErr := strconv.ParseUint(aptUser.Gid, 10, 32)
			if uidErr == nil && gidErr == nil {
				testBin := ""
				for _, candidate := range []string{"/usr/bin/test", "/bin/test"} {
					if _, statErr := os.Stat(candidate); statErr == nil {
						testBin = candidate
						break
					}
				}
				if testBin == "" {
					testBin, _ = exec.LookPath("test")
				}
				if testBin != "" {
					cmd := exec.CommandContext(ctx, testBin, "-r", path)
					cmd.SysProcAttr = &syscall.SysProcAttr{
						Credential: &syscall.Credential{
							Uid:         uint32(uid),
							Gid:         uint32(gid),
							NoSetGroups: true,
						},
					}
					if out, runErr := cmd.CombinedOutput(); runErr != nil {
						return fmt.Errorf("_apt 用户无法读取公钥文件 %s: %v (%s)", path, runErr, boundedCFMeshError(string(out)))
					}
				}
			}
		}
	}
	return nil
}

func cfMeshSystemdSocketListener() (net.Listener, error) {
	pidStr := os.Getenv("LISTEN_PID")
	fdsStr := os.Getenv("LISTEN_FDS")
	if pidStr == "" || fdsStr == "" {
		return nil, nil
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid != os.Getpid() {
		return nil, nil
	}
	fds, err := strconv.Atoi(fdsStr)
	if err != nil || fds < 1 {
		return nil, nil
	}
	_ = os.Unsetenv("LISTEN_PID")
	_ = os.Unsetenv("LISTEN_FDS")
	_ = os.Unsetenv("LISTEN_FDNAMES")
	syscall.CloseOnExec(3)
	file := os.NewFile(3, "oboard-cf-mesh-installer.socket")
	if file == nil {
		return nil, errors.New("systemd socket fd 3 is unavailable")
	}
	defer file.Close()
	return net.FileListener(file)
}

func cfMeshAcquireInstallerLock(ctx context.Context, lockPath string, wait time.Duration) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := tryLockHostFile(file)
		if err == nil {
			return file, nil
		}
		if !hostLockContended(err) {
			_ = file.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			_ = file.Close()
			return nil, errCFMeshInstallerLockBusy
		}
		select {
		case <-ctx.Done():
			_ = file.Close()
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func cfMeshReleaseInstallerLock(file *os.File) {
	if file == nil {
		return
	}
	unlockHostFile(file)
	_ = file.Close()
}
