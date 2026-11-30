package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/OboardProject/oboard-agent/internal/auditwire"
)

func (r *Runner) activityLocal(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://oboard-sb"+path, body)
	if err != nil {
		return err
	}
	client := r.coreClient
	if client == nil {
		client = unixHTTPClient(r.coreAPISocketPath())
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("activity local status %d", res.StatusCode)
	}
	if output != nil {
		return json.NewDecoder(io.LimitReader(res.Body, auditwire.MaxReportBytes+1)).Decode(output)
	}
	return nil
}

// The synced pending file is the ownership boundary: local ACK follows fsync,
// Controller ACK precedes removal. Failed saves never advance either boundary.
func (r *Runner) collectAndReportAccountActivity(ctx context.Context) (outErr error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r.connectionAuditMu.Lock()
	defer r.connectionAuditMu.Unlock()
	path := r.statePath("account-activity-pending.json")
	if !r.Config().ConnectionAuditEnabled {
		return r.clearAccountActivityPending()
	}
	if !r.activityPendingLoaded {
		var loaded []auditwire.Report
		raw, err := r.stateReadPath(path)
		if err == nil {
			if len(raw) > auditwire.MaxPendingBytes {
				return errors.New("activity pending over budget")
			}
			if err = json.Unmarshal(raw, &loaded); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		r.activityPending = loaded
		r.activityPendingLoaded = true
	}
	pending := r.activityPending
	defer func() { r.noteSyncOutcome("account_activity", "durable_delivery", 0, len(pending), outErr) }()

	save := func(items []auditwire.Report) error {
		if items == nil {
			items = []auditwire.Report{}
		}
		b, e := json.Marshal(items)
		if e != nil {
			return e
		}
		if len(items) > auditwire.MaxPending || len(b) > auditwire.MaxPendingBytes {
			return errors.New("activity pending capacity")
		}
		if e = os.MkdirAll(r.stateDir(), 0700); e != nil {
			return e
		}
		if e = r.stateWritePathSynced(path, b, 0600); e != nil {
			return e
		}
		r.activityPending = items
		r.activityPendingLoaded = true
		return nil
	}
	accept := func(report *auditwire.Report, ack func() error) error {
		if report == nil {
			return nil
		}
		encoded, e := json.Marshal(report)
		if e != nil {
			return e
		}
		if len(encoded) > auditwire.MaxReportBytes || len(report.Items) > 4096 {
			return errors.New("activity report capacity")
		}
		for _, p := range pending {
			if p.CollectorBootID == report.CollectorBootID && p.StreamType == report.StreamType && p.Sequence == report.Sequence {
				old, _ := json.Marshal(p)
				if !bytes.Equal(old, encoded) {
					return errors.New("activity local identity conflict")
				}
				return ack()
			}
		}
		next := make([]auditwire.Report, len(pending)+1)
		copy(next, pending)
		next[len(pending)] = *report
		if e = save(next); e != nil {
			return e
		}
		pending = next
		return ack()
	}
	controllerUnix := int64(0)
	if reference, ok := r.controllerReferenceNow(); ok {
		controllerUnix = reference.Unix()
	}
	_ = r.activityLocal(ctx, http.MethodPost, "/activity/clock", map[string]int64{"controller_unix": controllerUnix}, nil)
	if r.connectionAudit != nil {
		now := r.connectionAudit.activityNow().Unix()
		r.connectionAudit.activity.AlignClock(now, controllerUnix > 0 && now >= controllerUnix-5 && now <= controllerUnix+5)
	}
	var kernel *auditwire.Report
	localErr := r.activityLocal(ctx, http.MethodGet, "/activity/read", nil, &kernel)
	if localErr == nil {
		localErr = accept(kernel, func() error {
			return r.activityLocal(ctx, http.MethodPost, "/activity/ack", auditwire.Ack{CollectorBootID: kernel.CollectorBootID, Sequence: kernel.Sequence}, nil)
		})
	}
	if r.connectionAudit != nil && (r.sshInboundManager.hasActiveListeners() || r.connectionAudit.activity.HasData()) {
		ssh := r.connectionAudit.activity.Read(r.connectionAudit.activityNow(), "ssh")
		if e := accept(ssh, func() error { r.connectionAudit.activity.Ack(ssh.CollectorBootID, ssh.Sequence); return nil }); e != nil {
			localErr = e
		}
	}
	r.noteSyncOutcome("account_activity_local", "persist_then_ack", 0, len(pending), localErr)
	// Bounded catch-up: coalesce spool persistence to one synced write per batch
	// instead of rewriting up to 16 MiB on every acknowledged report. Controller
	// receipt deduplication keeps a crash before the final save idempotent.
	removed := 0
	var sendErr error
	for sent := 0; sent < 8 && len(pending) > 0; sent++ {
		var ack auditwire.Ack
		if sendErr = r.postControllerJSON(ctx, "/api/v1/agent/account-activity", pending[0], &ack, true); sendErr != nil {
			break
		}
		if ack.Sequence != pending[0].Sequence || (!ack.Accepted && !ack.Terminal) {
			sendErr = errors.New("activity response did not acknowledge report")
			break
		}
		if ack.Terminal && ack.Reason != "expired" && ack.Reason != "disabled" && ack.Reason != "subject_removed" {
			sendErr = errors.New("activity unknown terminal reason")
			break
		}
		pending = pending[1:]
		removed++
	}
	if removed > 0 {
		remaining := append([]auditwire.Report{}, pending...)
		if err := save(remaining); err != nil {
			return err
		}
		pending = remaining
	}
	if sendErr != nil {
		return sendErr
	}
	return localErr
}

func (r *Runner) clearAccountActivityPending() error {
	r.activityPending = nil
	r.activityPendingLoaded = false
	err := os.Remove(r.statePath("account-activity-pending.json"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
