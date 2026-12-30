package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/OboardProject/oboard-agent/internal/model"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const qgaPolicyFile = "qga-policy.json"
const qgaSpoolFile = "qga-events.json"

type qgaSpool struct {
	Cursor                      string
	Since                       int64
	Dropped, NotifiedDropped    uint64
	Pending                     []model.QGAEvent
	LastJournal, LastProtection string
}

var qgaRPC = regexp.MustCompile(`\bguest-[a-z0-9-]+\b`)
var qgaEncoded = regexp.MustCompile(`(?:echo|printf|base64:)\s+['"]?([A-Za-z0-9+/]{8,}={0,2})['"]?\s*\|\s*base64\s+(?:-d|--decode)\b`)

func qgaHash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func parseQGA(cursor, msg string, at time.Time) (model.QGAEvent, bool) {
	rpc := qgaRPC.FindString(msg)
	prefix, _, _ := strings.Cut(msg, rpc)
	if rpc == "" || strings.Contains(prefix, "disabling command:") || strings.Contains(prefix, "enabling command:") {
		return model.QGAEvent{}, false
	}
	switch rpc {
	case "guest-fsfreeze":
		rpc = "guest-fsfreeze-freeze"
	case "guest-fsthaw":
		rpc = "guest-fsfreeze-thaw"
	}
	if !model.KnownQGARPC(rpc) {
		rpc = "unknown"
	}
	e := model.QGAEvent{ID: qgaHash([]byte(cursor)), At: at, Last: at, Count: 1, RPC: rpc, Result: "未知"}
	if strings.HasPrefix(msg, rpc+" failed, handle:") {
		e.Result = "失败"
	}
	e.Reason = model.QGARisk(rpc, msg)
	if rpc == "guest-exec" && len(msg) <= 65536 {
		if m := qgaEncoded.FindStringSubmatch(msg); m != nil {
			if decoded, err := base64.StdEncoding.Strict().DecodeString(m[1]); err == nil {
				e.SHA256 = qgaHash(decoded)
				e.Reason = model.QGARisk(rpc, string(decoded))
				if e.Reason == "程序或脚本执行" {
					e.Reason = "编码脚本"
				}
			}
		}
	}
	e.Risk = model.QGAReasons[e.Reason]
	return e, true
}
func (q *qgaSpool) add(e model.QGAEvent) {
	if e.Risk == "low" {
		for i := len(q.Pending) - 1; i >= 0; i-- {
			p := &q.Pending[i]
			if p.RPC == e.RPC && p.At.Truncate(5*time.Minute) == e.At.Truncate(5*time.Minute) && p.Count < 1000000 && !e.At.Before(p.Last) {
				p.Last = e.At
				p.Count++
				return
			}
		}
	}
	if len(q.Pending) >= 2048 {
		q.Dropped++
		idx := -1
		for i, p := range q.Pending {
			if p.Risk == "low" || p.Risk != "high" && e.Risk == "high" {
				idx = i
				break
			}
		}
		if idx < 0 {
			return
		}
		q.Pending = append(q.Pending[:idx], q.Pending[idx+1:]...)
	}
	q.Pending = append(q.Pending, e)
}
func (q *qgaSpool) alert(reason string) {
	now := time.Now().UTC()
	q.add(model.QGAEvent{ID: qgaHash([]byte(reason + now.String())), At: now, Last: now, Count: 1, RPC: "monitor", Risk: model.QGAReasons[reason], Reason: reason, Result: "未知"})
}

type qgaRecord struct {
	Cursor    string          `json:"__CURSOR"`
	Timestamp string          `json:"__REALTIME_TIMESTAMP"`
	Message   json.RawMessage `json:"MESSAGE"`
}

func startQGAFollow(ctx context.Context, cursor string, since int64) (<-chan qgaRecord, context.CancelFunc) {
	follow, cancel := context.WithCancel(ctx)
	records := make(chan qgaRecord, 32)
	go qgaFollow(follow, cursor, since, records)
	return records, cancel
}

func qgaFollow(ctx context.Context, cursor string, since int64, records chan<- qgaRecord) {
	defer close(records)
	args := []string{"--no-pager", "--quiet", "--output=json", "--follow", "--no-tail", "--output-fields=MESSAGE", "_EXE=/usr/bin/qemu-ga", "_EXE=/usr/sbin/qemu-ga"}
	if cursor != "" {
		args = append(args, "--cursor="+cursor)
	} else {
		args = append(args, "--since=@"+strconv.FormatInt(since, 10))
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(child, "journalctl", args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	defer pipe.Close()
	sc := bufio.NewScanner(pipe)
	sc.Buffer(nil, 256<<10)
	for sc.Scan() {
		var rec qgaRecord
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Cursor == "" || len(rec.Cursor) > 2048 {
			rec = qgaRecord{}
		}
		select {
		case records <- rec:
		case <-ctx.Done():
			return
		}
	}
}
func (r *Runner) qgaPolicy() (model.QGARequest, error) {
	req := model.QGARequest{Policy: model.QGAPolicy{Mode: "observe"}}
	b, err := r.stateRead(qgaPolicyFile)
	if os.IsNotExist(err) {
		return req, nil
	}
	if err != nil || json.Unmarshal(b, &req) != nil || !req.Policy.Valid() {
		return req, fmt.Errorf("qga_policy_unreadable")
	}
	return req, nil
}
func (r *Runner) applyQGA(raw string) (string, string) {
	r.qgaMu.Lock()
	defer r.qgaMu.Unlock()
	defer r.qgaRefresh.Store(true)
	fail := func(code string) (string, string) { return "failed", jsonMap(map[string]any{"message": code}) }
	var req model.QGARequest
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if runtime.GOOS != "linux" || d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || req.Revision <= 0 || !req.Policy.Valid() {
		return fail("invalid_qga_policy")
	}
	old, err := r.qgaPolicy()
	if err != nil || req.Revision <= old.Revision {
		return fail("stale_qga_policy")
	}
	local, err := r.localSecurityStore().Load()
	if err != nil || local.Mode == model.RemoteAccessModeHardened {
		return fail("qga_local_denied")
	}
	save := func() error {
		b, _ := json.Marshal(req)
		return r.stateWritePathSynced(r.statePath(qgaPolicyFile), b, 0600)
	}
	if err := applyQGAProtection(old.Policy, req.Policy, save); err != nil {
		return fail(err.Error())
	}
	return "succeeded", jsonMap(map[string]any{"revision": req.Revision})
}
func (q *qgaSpool) batch(now time.Time) []model.QGAEvent {
	var batch []model.QGAEvent
	for _, priority := range []bool{true, false} {
		for _, e := range q.Pending {
			if (e.Risk == "high") != priority {
				continue
			}
			if e.Risk == "low" && now.Before(e.At.Truncate(5*time.Minute).Add(5*time.Minute)) {
				continue
			}
			batch = append(batch, e)
			if len(batch) == 64 {
				return batch
			}
		}
	}
	return batch
}

// A broken checkpoint must not be overwritten or silently disable monitoring.
func (r *Runner) qgaStorageAlert(ctx context.Context, failure *qgaSpool) {
	if len(failure.Pending) == 0 {
		failure.alert("监测中断")
	}
	send, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	status := model.QGAStatus{Service: "unknown", Journal: "unavailable", Protection: "drift", Checked: time.Now().UTC()}
	_ = r.postControllerJSON(send, "/api/v1/agent/qga", model.QGABatch{Status: status, Events: failure.Pending}, nil, true)
}

func (r *Runner) qgaLoop(ctx context.Context) {
	if runtime.GOOS != "linux" {
		return
	}
	var q, failure qgaSpool
	for {
		b, err := r.stateRead(qgaSpoolFile)
		if os.IsNotExist(err) {
			break
		}
		var saved qgaSpool
		if err == nil && json.Unmarshal(b, &saved) == nil && len(saved.Pending) <= 2048 {
			q = saved
			break
		}
		r.qgaStorageAlert(ctx, &failure)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
	if len(failure.Pending) > 0 {
		q.LastJournal = "unavailable"
		failure = qgaSpool{}
	}
	var nextStorageNotice time.Time
	var status model.QGAStatus
	var records <-chan qgaRecord
	var stop context.CancelFunc
	stopFollow := func() {
		if stop != nil {
			stop()
			stop = nil
			records = nil
		}
	}
	defer stopFollow()
	var nextCheck, nextSend time.Time
	var expected string
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	dirty := false
	for {
		select {
		case <-ctx.Done():
			return
		case rec, ok := <-records:
			if !ok {
				stopFollow()
				status.Journal = "unavailable"
				nextSend = time.Time{}
				continue
			}
			if expected != "" {
				match := expected == rec.Cursor
				expected = ""
				if match {
					continue
				}
				q.alert("日志采集缺口")
			}
			dirty = true
			if rec.Cursor != "" {
				q.Cursor = rec.Cursor
			}
			us, err := strconv.ParseInt(rec.Timestamp, 10, 64)
			var msg string
			if rec.Cursor == "" || err != nil || us <= 0 || us > 253402300799999999 || string(rec.Message) == "null" || json.Unmarshal(rec.Message, &msg) != nil {
				q.alert("日志采集缺口")
				continue
			}
			if e, yes := parseQGA(rec.Cursor, msg, time.UnixMicro(us).UTC()); yes {
				q.add(e)
			}
			continue
		case now := <-tick.C:
			if r.qgaRefresh.Swap(false) || now.After(nextCheck) {
				nextCheck = now.Add(time.Minute)
				nextSend = time.Time{}
				r.qgaMu.Lock()
				req, err := r.qgaPolicy()
				status = discoverQGA(ctx, req)
				r.qgaMu.Unlock()
				if err != nil {
					status.Protection = "drift"
					status.Journal = "unavailable"
				}
				if status.Journal == "partial" && records == nil {
					if q.Since == 0 {
						q.Since = now.Unix()
						dirty = true
					}
					expected = q.Cursor
					records, stop = startQGAFollow(ctx, q.Cursor, q.Since)
				} else if status.Journal != "partial" && records != nil {
					stopFollow()
				}
				if err == nil && !req.Policy.Monitor && q.Since != 0 {
					q.Since = 0
					q.Cursor = ""
					dirty = true
				}
			}
			if q.LastJournal != status.Journal {
				if status.Journal == "unavailable" {
					q.alert("监测中断")
				} else if q.LastJournal == "unavailable" && status.Journal == "partial" {
					q.alert("监测恢复")
				}
				q.LastJournal = status.Journal
				dirty = true
			}
			if q.LastProtection != status.Protection {
				if status.Protection == "drift" {
					q.alert("防护策略异常")
				} else if q.LastProtection == "drift" {
					q.alert("防护恢复")
				}
				q.LastProtection = status.Protection
				dirty = true
			}
			if q.Dropped > q.NotifiedDropped && len(q.Pending) < 2048 {
				q.alert("采集队列溢出")
				q.NotifiedDropped = q.Dropped
				dirty = true
			}
			if dirty {
				b, _ := json.Marshal(q)
				if r.stateWritePathSynced(r.statePath(qgaSpoolFile), b, 0600) != nil {
					if now.After(nextStorageNotice) {
						r.qgaStorageAlert(ctx, &failure)
						nextStorageNotice = now.Add(time.Minute)
					}
					continue
				}
				dirty = false
				if len(failure.Pending) > 0 {
					failure = qgaSpool{}
					q.LastJournal = "unavailable"
					nextCheck = time.Time{}
					continue
				}
			}
			if now.Before(nextSend) {
				continue
			}
			status.Dropped = q.Dropped
			batch := q.batch(now)
			if len(batch) == 0 && !nextSend.IsZero() && now.Before(nextCheck) {
				continue
			}
			var ack struct {
				Accepted bool `json:"accepted"`
			}
			send, cancel := context.WithTimeout(ctx, 8*time.Second)
			err := r.postControllerJSON(send, "/api/v1/agent/qga", model.QGABatch{Status: status, Events: batch}, &ack, true)
			cancel()
			if err != nil || !ack.Accepted {
				nextSend = now.Add(10 * time.Second)
				continue
			}
			nextSend = now.Add(time.Second)
			if len(batch) > 0 {
				ids := map[string]bool{}
				for _, e := range batch {
					ids[e.ID] = true
				}
				keep := q.Pending[:0]
				for _, e := range q.Pending {
					if !ids[e.ID] {
						keep = append(keep, e)
					}
				}
				q.Pending = keep
				dirty = true
			}
		}
	}
}

func qgaContent(p model.QGAPolicy) []byte {
	if p.Mode == "observe" {
		return nil
	}
	key := "block-rpcs"
	if p.Mode == "readonly" {
		key = "allow-rpcs"
	}
	return []byte("# OBoard QGA\n[general]\n" + key + "=" + strings.Join(p.RPCs(), ",") + "\n")
}
func matchesQGADump(out string, p model.QGAPolicy) bool {
	values := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(line, "=")
		values[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	for _, key := range []string{"block-rpcs", "allow-rpcs"} {
		raw, ok := values[key]
		if !ok {
			return false
		}
		if p.Mode == "observe" || (key == "allow-rpcs") != (p.Mode == "readonly") {
			if raw != "" {
				return false
			}
			continue
		}
		got, want := strings.Split(raw, ","), p.RPCs()
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			return false
		}
	}
	return true
}
