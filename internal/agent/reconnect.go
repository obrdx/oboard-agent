package agent

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/rand"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/agentlink"
)

const (
	reconnectAuthMin = 2 * time.Minute
	reconnectAuthMax = 5 * time.Minute
)

func reconnectDelay(agentID, controllerURL string, failures int, firstAfterDrop, authFailure bool) time.Duration {
	if authFailure {
		span := reconnectAuthMax - reconnectAuthMin
		return reconnectAuthMin + time.Duration(rand.Int63n(int64(span)+1))
	}
	if firstAfterDrop {
		return reconnectSpreadDelay(agentID, controllerURL)
	}
	return reconnectFailureDelay(failures)
}

func reconnectSpreadDelay(agentID, controllerURL string) time.Duration {
	sum := sha256.Sum256([]byte(strings.TrimSpace(agentID) + "\x00" + strings.TrimSpace(controllerURL)))
	ms := binary.BigEndian.Uint16(sum[:2]) % 5000
	return time.Duration(ms) * time.Millisecond
}

func reconnectFailureDelay(failures int) time.Duration {
	if failures < 0 {
		failures = 0
	}
	max := time.Second
	if failures >= 6 {
		max = 60 * time.Second
	} else if failures > 0 {
		max = time.Second << failures
		if max > 60*time.Second {
			max = 60 * time.Second
		}
	}
	return time.Duration(rand.Int63n(int64(max) + 1))
}

func isAuthReconnectError(err error) bool {
	if err == nil {
		return false
	}
	var authError *agentlink.AuthError
	if errors.As(err, &authError) {
		return true
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "401") || strings.Contains(msg, "unauthorized") {
		return true
	}
	for _, code := range []string{"identity_unknown", "token_mismatch", "identity_replaced"} {
		if strings.Contains(msg, code) {
			return true
		}
	}
	return false
}

func agentpresenceReason(code string) string {
	switch code {
	case "identity_unknown":
		return "主控没有这台 Agent 的身份记录"
	case "token_mismatch":
		return "本机凭证与主控绑定不一致"
	case "identity_replaced":
		return "这台服务器已重新注册，当前凭证已失效"
	default:
		return code
	}
}
