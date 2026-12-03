//go:build windows

package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"time"
)

func cfMeshChownRoot(string) error {
	return nil
}

func cfMeshVerifyKeyringReadableByAptOS(context.Context, string) error {
	return errors.New("cf_mesh installer is only supported on Linux systemd hosts")
}

func cfMeshSystemdSocketListener() (net.Listener, error) {
	return nil, nil
}

func cfMeshAcquireInstallerLock(context.Context, string, time.Duration) (*os.File, error) {
	return nil, errors.New("cf_mesh installer is only supported on Linux systemd hosts")
}

func cfMeshReleaseInstallerLock(*os.File) {}
