package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/logging"
	"github.com/OboardProject/oboard-agent/internal/model"
	"github.com/OboardProject/oboard-agent/internal/security"
)

const (
	kernelCapabilityRuntimeUsers = "runtime_users_v1"
	usersSyncInterval            = 30 * time.Second
	usersMergeDebounce           = 120 * time.Millisecond
)

type persistedRuntimeUsers struct {
	Current *model.UsersInstallRequest `json:"current,omitempty"`
	Commit  string                     `json:"commit,omitempty"`
	BootID  string                     `json:"boot_id,omitempty"`
	// Applied is what this node actually has installed. It is persisted so a
	// restart still knows which revision it is on: without it the Agent
	// reported nothing after a restart, and an envelope older than the
	// installed one had nothing to be compared against.
	Applied *model.UsersAppliedSnapshot `json:"applied,omitempty"`
}

type kernelUsersStatus struct {
	Outbounds     *[]string         `json:"outbounds,omitempty"`
	UsersRevision int64             `json:"users_revision"`
	UsersDigest   string            `json:"users_digest"`
	BootID        string            `json:"boot_id"`
	PerInbound    map[string]string `json:"per_inbound,omitempty"`
}

func (r *Runner) runtimeUsersPath() string {
	return r.statePath("runtime-users.json")
}

func (r *Runner) appliedUsers() *model.UsersAppliedSnapshot {
	r.runtimeUsersMu.Lock()
	defer r.runtimeUsersMu.Unlock()
	if r.runtimeUsersApplied == nil {
		return nil
	}
	copy := *r.runtimeUsersApplied
	return &copy
}

func (r *Runner) loadPersistedRuntimeUsers() {
	r.runtimeUsersMu.Lock()
	defer r.runtimeUsersMu.Unlock()
	raw, err := r.stateReadPath(r.runtimeUsersPath())
	if err != nil {
		return
	}
	var state persistedRuntimeUsers
	if json.Unmarshal(raw, &state) != nil || state.Current == nil || state.Current.Mode != "full" || state.Current.Chunk != nil {
		return
	}
	r.runtimeUsersCurrent = state.Current
	r.runtimeUsersBootID = state.BootID
	if state.Applied != nil && state.Applied.Revision > 0 {
		applied := *state.Applied
		r.runtimeUsersApplied = &applied
	}
}

func (r *Runner) persistRuntimeUsersLocked() error {
	state := persistedRuntimeUsers{Current: r.runtimeUsersCurrent, Commit: "current", BootID: r.runtimeUsersBootID, Applied: r.runtimeUsersApplied}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.stateDir(), 0o700); err != nil {
		return err
	}
	return r.stateWritePath(r.runtimeUsersPath(), data, 0o600)
}

var errUsersEnvelopeRejected = errors.New("users envelope rejected")

func (r *Runner) verifyUsersEnvelope(envelope model.UsersEnvelope) (model.UsersInstallRequest, error) {
	var req model.UsersInstallRequest
	cfg := r.Config()
	if cfg.ServerID > 0 && envelope.ServerID != cfg.ServerID {
		return req, fmt.Errorf("%w: server_id %d does not match enrolled server %d", errUsersEnvelopeRejected, envelope.ServerID, cfg.ServerID)
	}
	if strings.TrimSpace(envelope.UsersJSON) == "" || strings.TrimSpace(envelope.Signature) == "" {
		return req, fmt.Errorf("%w: missing users or signature", errUsersEnvelopeRejected)
	}
	if err := json.Unmarshal([]byte(envelope.UsersJSON), &req); err != nil {
		return req, fmt.Errorf("%w: %v", errUsersEnvelopeRejected, err)
	}
	fields := security.UsersEnvelopeFields{ServerID: envelope.ServerID, MessageID: envelope.MessageID, Revision: req.UsersRevision, Digest: req.UsersDigest, UsersJSON: envelope.UsersJSON}
	if !security.VerifyUsersEnvelope(security.HashSecret(cfg.AgentToken), fields, envelope.Signature) {
		return req, fmt.Errorf("%w: signature verification failed", errUsersEnvelopeRejected)
	}
	if req.UsersRevision <= 0 || strings.TrimSpace(req.UsersDigest) == "" || (req.Mode != "full" && req.Mode != "delta") {
		return req, fmt.Errorf("%w: illegal users install", errUsersEnvelopeRejected)
	}
	if err := validatePSKInstall(req); err != nil {
		return req, fmt.Errorf("%w: %v", errUsersEnvelopeRejected, err)
	}
	return req, nil
}

// usersRevisionConflict decides whether a full install that names the revision
// this node already holds describes different desired state, or the same state
// with refreshed lease counters. It returns the name of the mismatched identity,
// or an empty string when the install may proceed.
//
// The full digest cannot answer this on its own. It covers the used/lease/reset
// counters the traffic lane owns, which move on every accepted traffic report,
// so the Controller re-delivers the same revision with a different full digest
// as a matter of course. Treating that as a conflict refused every delivery from
// then on: the revision only advances when the content changes, so nothing on
// either side could ever move the node off the conflicting revision, and the
// node kept running credentials whose authorization was no longer being renewed.
func usersRevisionConflict(req model.UsersInstallRequest, applied model.UsersAppliedSnapshot) string {
	switch {
	case req.ContentDigest != "" && applied.ContentDigest != "":
		if req.ContentDigest != applied.ContentDigest {
			return "content digest"
		}
		return ""
	case req.ContentDigest != "":
		// This node applied its current revision before it recorded content
		// identity, so there is nothing to compare against. The install is
		// signed desired state at a revision that is not older than ours and it
		// names its own content, so applying it converges; refusing would keep
		// exactly the nodes this fix exists for stuck on the old binding.
		return ""
	case req.UsersDigest != applied.Digest:
		return "digest"
	default:
		return ""
	}
}

func usersInstallIsRevoke(req model.UsersInstallRequest) bool {
	if len(req.Entries) == 0 && req.Mode == "full" {
		return true
	}
	for _, entry := range req.Entries {
		if entry.Credential == (model.UsersCredential{}) {
			return true
		}
	}
	return false
}

func (r *Runner) applyUsersEnvelope(ctx context.Context, envelope model.UsersEnvelope) model.UsersAck {
	ack := model.UsersAck{Type: model.AgentControlUsersAck, MessageID: envelope.MessageID}
	req, err := r.verifyUsersEnvelope(envelope)
	if err != nil {
		logging.Warnf("users envelope rejected message=%s: %v", envelope.MessageID, err)
		ack.Error = err.Error()
		ack.Applied = r.appliedUsers()
		return ack
	}
	ack.Revision, ack.Digest = req.UsersRevision, req.UsersDigest
	outcome, err := r.applyRuntimeUsers(ctx, req)
	ack.Runtimes = outcome.runtimes
	ack.BootID = outcome.bootID
	ack.Applied = r.appliedUsers()
	if err != nil {
		ack.Error = err.Error()
		return ack
	}
	if outcome.runtimes["kernel"] == "incomplete" {
		return ack
	}
	ack.Revision, ack.Digest = outcome.revision, outcome.digest
	ack.Confirmed = true
	if ack.Runtimes == nil {
		ack.Runtimes = map[string]string{}
	}
	ack.Runtimes["runtime_verified"] = strconv.FormatBool(outcome.verified)
	return ack
}

type runtimeUsersApplyOutcome struct {
	revision int64
	digest   string
	bootID   string
	verified bool
	runtimes map[string]string
}

func (r *Runner) applyRuntimeUsers(ctx context.Context, req model.UsersInstallRequest) (outcome runtimeUsersApplyOutcome, resultErr error) {
	stage := "persist"
	defer func() {
		if req.UsersRevision > 0 || resultErr != nil {
			r.noteSyncOutcome("runtime_users", stage, req.UsersRevision, len(req.Entries), resultErr)
		}
	}()
	r.runtimeUsersApplyMu.Lock()
	defer r.runtimeUsersApplyMu.Unlock()
	if err := validatePSKInstall(req); err != nil {
		return outcome, err
	}
	// A users install is desired state, not an event: replaying one that is
	// older than what this node already runs would reinstate credentials a
	// later revision revoked. The same revision with different content is a
	// conflict rather than an update, matching the task version gate.
	if applied := r.appliedUsers(); applied != nil && applied.Revision > 0 {
		switch {
		case req.UsersRevision < applied.Revision:
			outcome.runtimes = map[string]string{"kernel": "superseded"}
			outcome.revision, outcome.digest, outcome.bootID = applied.Revision, applied.Digest, applied.BootID
			outcome.verified = true
			return outcome, nil
		case req.UsersRevision == applied.Revision && req.Mode == "full" && req.Chunk == nil:
			if conflict := usersRevisionConflict(req, *applied); conflict != "" {
				return outcome, fmt.Errorf("users revision %d already applied with a different %s", req.UsersRevision, conflict)
			}
		}
	}
	for _, entry := range req.Entries {
		if entry.Credential.PSK != "" && !r.kernelSupportsUsersCapability("runtime_users_snell_psk_v1") {
			return outcome, fmt.Errorf("snell_multi_psk_unsupported")
		}
	}
	outcome.runtimes = map[string]string{}
	if !r.kernelSupportsRuntimeUsers() {
		outcome.runtimes["kernel"] = "unsupported"
		outcome.revision, outcome.digest = req.UsersRevision, req.UsersDigest
		return outcome, fmt.Errorf("kernel does not advertise %s", kernelCapabilityRuntimeUsers)
	}
	stage = "kernel_apply"
	body, err := json.Marshal(req)
	if err != nil {
		return outcome, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://oboard-sb/users/install", bytes.NewReader(body))
	if err != nil {
		return outcome, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	res, err := r.coreAPIClient().Do(httpReq)
	if err != nil {
		outcome.runtimes["kernel"] = "unreachable"
		return outcome, fmt.Errorf("apply kernel users: %w", err)
	}
	payload, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	res.Body.Close()
	if res.StatusCode == http.StatusAccepted {
		outcome.runtimes["kernel"] = "incomplete"
		outcome.revision, outcome.digest = req.UsersRevision, req.UsersDigest
		return outcome, nil
	}
	if res.StatusCode != http.StatusOK {
		outcome.runtimes["kernel"] = "rejected"
		switch code := res.Header.Get("X-OBoard-Users-Error"); code {
		case "missing_inbound", "missing_outbound":
			outcome.runtimes["kernel"] = code
		}
		return outcome, fmt.Errorf("kernel users status %d: %s", res.StatusCode, strings.TrimSpace(string(payload)))
	}
	outcome.runtimes["kernel"] = "applied"
	stage = "kernel_verify"
	status, err := r.readKernelUsersStatus(ctx)
	if err != nil {
		outcome.runtimes["kernel"] = "readback_failed"
		return outcome, err
	}
	if status.UsersRevision != req.UsersRevision || status.UsersDigest != req.UsersDigest || status.BootID == "" {
		outcome.runtimes["kernel"] = "mismatch"
		return outcome, fmt.Errorf("kernel reports users revision=%d digest=%s, expected revision=%d digest=%s", status.UsersRevision, status.UsersDigest, req.UsersRevision, req.UsersDigest)
	}
	r.runtimeUsersMu.Lock()
	previous, previousBoot, previousApplied := r.runtimeUsersCurrent, r.runtimeUsersBootID, r.runtimeUsersApplied
	if req.Chunk == nil && req.Mode == "full" {
		r.runtimeUsersCurrent = &req
	} else {
		r.runtimeUsersCurrent = nil
	}
	r.runtimeUsersBootID = status.BootID
	// The applied snapshot is set before the persist so what lands on disk is
	// the state this node is actually in, not the previous one.
	r.runtimeUsersApplied = &model.UsersAppliedSnapshot{Revision: status.UsersRevision, Digest: status.UsersDigest, BootID: status.BootID, ContentDigest: req.ContentDigest}
	if err := r.persistRuntimeUsersLocked(); err != nil {
		r.runtimeUsersCurrent, r.runtimeUsersBootID, r.runtimeUsersApplied = previous, previousBoot, previousApplied
		r.runtimeUsersMu.Unlock()
		return outcome, err
	}
	r.runtimeUsersMu.Unlock()
	if req.Chunk != nil || req.Mode == "delta" {
		r.wakeUsersSync()
	}
	outcome.revision, outcome.digest, outcome.bootID = status.UsersRevision, status.UsersDigest, status.BootID
	outcome.runtimes["kernel"] = "verified"
	outcome.verified = true
	return outcome, nil
}

func (r *Runner) kernelSupportsRuntimeUsers() bool {
	return r.kernelSupportsUsersCapability(kernelCapabilityRuntimeUsers)
}
func (r *Runner) kernelSupportsUsersCapability(want string) bool {
	r.mu.Lock()
	capabilities := append([]string(nil), r.lastKernelCapabilities...)
	r.mu.Unlock()
	if len(capabilities) == 0 {
		_, capabilities = r.coreIdentity()
	}
	for _, capability := range capabilities {
		if capability == want {
			return true
		}
	}
	return false
}

func (r *Runner) readRuntimeUserTopology() *model.RuntimeUserTopology {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	status, err := r.readKernelUsersStatus(ctx)
	if err != nil || status.Outbounds == nil {
		return nil
	}
	topology := &model.RuntimeUserTopology{BootID: status.BootID, Outbounds: *status.Outbounds}
	for tag, capability := range status.PerInbound {
		if capability != "" {
			topology.Inbounds = append(topology.Inbounds, tag)
		}
	}
	sort.Strings(topology.Inbounds)
	return topology
}

func (r *Runner) readKernelUsersStatus(ctx context.Context) (kernelUsersStatus, error) {
	var status kernelUsersStatus
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://oboard-sb/users/status", nil)
	if err != nil {
		return status, err
	}
	res, err := r.coreAPIClient().Do(req)
	if err != nil {
		return status, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return status, fmt.Errorf("kernel users status %d", res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&status); err != nil {
		return status, err
	}
	return status, nil
}

func (r *Runner) reapplyPersistedRuntimeUsers(ctx context.Context, config []byte) error {
	r.runtimeUsersMu.Lock()
	current := r.runtimeUsersCurrent
	r.runtimeUsersMu.Unlock()
	if current == nil || current.UsersRevision <= 0 {
		r.loadPersistedRuntimeUsers()
		r.runtimeUsersMu.Lock()
		current = r.runtimeUsersCurrent
		r.runtimeUsersMu.Unlock()
	}
	if current == nil || current.UsersRevision <= 0 || !r.kernelSupportsRuntimeUsers() {
		return nil
	}
	// A persisted snapshot belongs to the configuration it was installed
	// against. Replaying it over a configuration that no longer declares those
	// inbounds can never converge, so the stale snapshot is discarded instead
	// of failing every later apply; Controller re-delivers the current desired
	// state when the new configuration still has a runtime-user scope.
	if runtimeUsersScopeStale(*current, config) {
		return r.dropPersistedRuntimeUsers()
	}
	_, err := r.applyRuntimeUsers(ctx, *current)
	return err
}

// runtimeUsersScopeStale reports whether a persisted install names an inbound
// the configuration being applied no longer declares as runtime-user managed.
// An unparsable configuration is never treated as evidence of staleness.
func runtimeUsersScopeStale(req model.UsersInstallRequest, config []byte) bool {
	var parsed struct {
		OBoard struct {
			RuntimeUsers struct {
				Inbounds []string `json:"inbounds"`
			} `json:"runtime_users"`
		} `json:"_oboard"`
	}
	if len(config) == 0 || json.Unmarshal(config, &parsed) != nil {
		return false
	}
	declared := map[string]struct{}{}
	for _, tag := range parsed.OBoard.RuntimeUsers.Inbounds {
		if tag = strings.TrimSpace(tag); tag != "" {
			declared[tag] = struct{}{}
		}
	}
	for _, tag := range req.Scope {
		if _, ok := declared[strings.TrimSpace(tag)]; !ok {
			return true
		}
	}
	return false
}

func (r *Runner) dropPersistedRuntimeUsers() error {
	r.runtimeUsersMu.Lock()
	defer r.runtimeUsersMu.Unlock()
	r.runtimeUsersCurrent = nil
	r.runtimeUsersApplied = nil
	if err := os.Remove(r.runtimeUsersPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (r *Runner) wakeUsersSync() {
	if r.usersSyncWake == nil {
		return
	}
	select {
	case r.usersSyncWake <- struct{}{}:
	default:
	}
}

func (r *Runner) startUsersSyncLoop(ctx context.Context) {
	if r.usersSyncWake == nil {
		r.usersSyncWake = make(chan struct{}, 1)
	}
	r.loadPersistedRuntimeUsers()
	go func() {
		timer := time.NewTimer(jitteredUsersInterval())
		defer timer.Stop()
		r.pullUsers(ctx, "startup")
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.usersSyncWake:
				r.pullUsers(ctx, "wake")
				timer.Reset(jitteredUsersInterval())
			case <-timer.C:
				r.pullUsers(ctx, "periodic")
				timer.Reset(jitteredUsersInterval())
			}
		}
	}()
}

func jitteredUsersInterval() time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(usersSyncInterval/3)))
	if err != nil {
		return usersSyncInterval
	}
	return usersSyncInterval + time.Duration(n.Int64())
}

func (r *Runner) pullUsers(ctx context.Context, reason string) {
	if ctx.Err() != nil {
		return
	}
	pullCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	headers := http.Header{}
	if applied := r.appliedUsers(); applied != nil {
		headers.Set("X-Oboard-Users-Revision", strconv.FormatInt(applied.Revision, 10))
		headers.Set("X-Oboard-Users-Digest", applied.Digest)
		headers.Set("X-Oboard-Users-Boot-Id", applied.BootID)
		if applied.ContentDigest != "" {
			headers.Set("X-Oboard-Users-Content-Digest", applied.ContentDigest)
		}
	}
	var envelope model.UsersEnvelope
	if err := r.controllerJSON(pullCtx, http.MethodGet, "/api/v1/agent/users-snapshot", headers, nil, &envelope, true); err != nil {
		r.noteSyncOutcome("users_pull", reason, 0, 0, err)
		return
	}
	if strings.TrimSpace(envelope.UsersJSON) == "" {
		return
	}
	ack := r.applyUsersEnvelope(pullCtx, envelope)
	if ack.Error != "" {
		r.noteSyncOutcome("users_pull", reason, ack.Revision, 0, errors.New(ack.Error))
		return
	}
	r.noteSyncOutcome("users_pull", reason, ack.Revision, 0, nil)
}
