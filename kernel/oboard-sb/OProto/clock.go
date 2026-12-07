// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"sync/atomic"
	"time"
)

var customClock atomic.Pointer[func() time.Time]

// SetTimeFunc configures the logical clock used by OProto handshakes,
// policy expiration checks, and managed authority TLS/replay validation.
// Passing nil restores time.Now.
func SetTimeFunc(fn func() time.Time) {
	if fn == nil {
		customClock.Store(nil)
		return
	}
	customClock.Store(&fn)
}

func currentTime() time.Time {
	if ptr := customClock.Load(); ptr != nil && *ptr != nil {
		return (*ptr)()
	}
	return time.Now()
}
