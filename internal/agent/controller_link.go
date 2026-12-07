package agent

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/agentlink"
	"github.com/OboardProject/oboard-agent/internal/logging"
)

// controllerLinkDiagnostics records why the Controller WebSocket keeps dropping
// without ever storing credentials or the signed query. It is Agent-local
// observability only: it is not part of the Agent wire contract and never
// carries a token, header, or URL query.
type controllerLinkDiagnostics struct {
	ConnectedAt             time.Time `json:"connected_at,omitempty"`
	LastConnectedAt         time.Time `json:"last_connected_at,omitempty"`
	LastDisconnectAt        time.Time `json:"last_disconnect_at,omitempty"`
	DisconnectClass         string    `json:"disconnect_class,omitempty"`
	DisconnectDetail        string    `json:"disconnect_detail,omitempty"`
	HandshakeHTTPStatus     int       `json:"handshake_http_status,omitempty"`
	WebSocketCloseCode      int       `json:"websocket_close_code,omitempty"`
	ReconnectCount          int64     `json:"reconnect_count"`
	ConsecutiveFailures     int64     `json:"consecutive_failures"`
	LastConnectedDurationMS int64     `json:"last_connected_duration_ms,omitempty"`
	UpdatedAt               time.Time `json:"updated_at"`
}

const (
	controllerLinkClassHandshake  = "handshake_rejected"
	controllerLinkClassDial       = "dial_failed"
	controllerLinkClassReadWrite  = "read_write_failed"
	controllerLinkClassShutdown   = "local_shutdown"
	controllerLinkStatePath       = "controller-link.json"
	controllerLinkDetailMaxLength = 200
)

// controllerSocketReadTimeout bounds how long a silent Controller link is
// treated as usable. Controller sends periodic heartbeats and pings, so
// silence this long means the link is gone even though TCP has not noticed;
// the Agent then reconnects instead of sitting on a dead socket.
const controllerSocketReadTimeout = 120 * time.Second

func (r *Runner) recordControllerLinkConnected(at time.Time) {
	r.controllerLinkMu.Lock()
	failures := r.controllerLink.ConsecutiveFailures
	r.controllerLink.ConnectedAt = at.UTC()
	r.controllerLink.LastConnectedAt = at.UTC()
	r.controllerLink.ReconnectCount++
	r.controllerLink.ConsecutiveFailures = 0
	r.controllerLink.UpdatedAt = at.UTC()
	snapshot := r.controllerLink
	r.controllerLinkMu.Unlock()
	r.writeControllerLinkDiagnostics(snapshot)
	logging.Infof("controller connection established: reconnects=%d previous_failures=%d", snapshot.ReconnectCount, failures)
}

func (r *Runner) recordControllerLinkClosed(at time.Time, lived time.Duration, err error) controllerLinkDiagnostics {
	class, detail := classifyControllerLinkError(err)
	r.controllerLinkMu.Lock()
	r.controllerLink.LastDisconnectAt = at.UTC()
	r.controllerLink.DisconnectClass = class
	r.controllerLink.DisconnectDetail = detail
	r.controllerLink.HandshakeHTTPStatus = 0
	r.controllerLink.WebSocketCloseCode = 0
	if !r.controllerLink.ConnectedAt.IsZero() {
		r.controllerLink.LastConnectedDurationMS = lived.Milliseconds()
		r.controllerLink.ConnectedAt = time.Time{}
	}
	if err != nil {
		r.controllerLink.ConsecutiveFailures++
	}
	r.controllerLink.UpdatedAt = at.UTC()
	snapshot := r.controllerLink
	r.controllerLinkMu.Unlock()
	r.writeControllerLinkDiagnostics(snapshot)
	return snapshot
}

func (r *Runner) writeControllerLinkDiagnostics(snapshot controllerLinkDiagnostics) {
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return
	}
	_ = r.stateWrite(controllerLinkStatePath, data, 0o600)
}

// classifyControllerLinkError turns a dial or read failure into a stable class
// plus a redacted detail.
func classifyControllerLinkError(err error) (class, detail string) {
	if err == nil {
		return controllerLinkClassShutdown, ""
	}
	var authError *agentlink.AuthError
	if errors.As(err, &authError) {
		return controllerLinkClassHandshake, scrubControllerLinkDetail(authError.Error())
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return controllerLinkClassDial, scrubControllerLinkDetail(err.Error())
	}
	return controllerLinkClassReadWrite, scrubControllerLinkDetail(err.Error())
}

// scrubControllerLinkDetail keeps the diagnostic free of the bearer token and
// of any signed query string that may appear inside a transport error.
func scrubControllerLinkDetail(detail string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return ""
	}
	if index := strings.Index(detail, "?"); index >= 0 {
		detail = detail[:index] + "?[redacted]"
	}
	detail = scrubDiagnosticOutput(detail)
	if len(detail) > controllerLinkDetailMaxLength {
		detail = detail[:controllerLinkDetailMaxLength]
	}
	return detail
}
