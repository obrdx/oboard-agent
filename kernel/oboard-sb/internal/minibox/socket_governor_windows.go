//go:build windows

package minibox

import (
	"errors"
	"os"
)

func isPermanentProcfsWriteError(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist)
}
