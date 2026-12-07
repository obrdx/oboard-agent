//go:build !windows

package minibox

import (
	"errors"
	"os"
	"syscall"
)

func isPermanentProcfsWriteError(err error) bool {
	return errors.Is(err, syscall.EROFS) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, os.ErrPermission) ||
		errors.Is(err, os.ErrNotExist)
}
