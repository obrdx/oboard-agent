package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/agentlink"
	"github.com/OboardProject/oboard-agent/internal/security"
)

// agentlinkControlConn adapts a binary-transport session to controlConn.
// The session's Run loop is started by connectAgentLink; ReadMessage pulls the
// envelopes Run delivers.
type agentlinkControlConn struct {
	session  *agentlink.Session
	messages chan []byte
	runErr   chan error
	started  bool
}

func newAgentlinkControlConn(session *agentlink.Session) *agentlinkControlConn {
	return &agentlinkControlConn{
		session:  session,
		messages: make(chan []byte, 128),
		runErr:   make(chan error, 1),
	}
}

// start launches the session read loop. It must be called exactly once
// before ReadMessage.
func (c *agentlinkControlConn) start() {
	if c.started {
		return
	}
	c.started = true
	go func() {
		c.runErr <- c.session.Run(func(envelope map[string]json.RawMessage) {
			encoded, err := json.Marshal(envelope)
			if err != nil {
				return
			}
			select {
			case c.messages <- encoded:
			case <-c.session.Closed():
			}
		})
	}()
}

func (c *agentlinkControlConn) Close() error {
	return c.session.Close()
}

func (c *agentlinkControlConn) RemoteAddr() string { return "agentlink" }

func (c *agentlinkControlConn) WriteJSON(payload any) error {
	return c.session.WriteMessage(payload)
}

func (c *agentlinkControlConn) ReadMessage() ([]byte, error) {
	c.start()
	select {
	case data := <-c.messages:
		return data, nil
	case err := <-c.runErr:
		if err != nil {
			return nil, err
		}
		return nil, errors.New("agentlink session ended")
	}
}

func (c *agentlinkControlConn) SetReadDeadline(t time.Time) error {
	// Deadlines are enforced inside the session read loop (90s read
	// deadline); the adapter has nothing to arm.
	_ = t
	return nil
}

// connectAgentLink establishes the binary transport session and runs the
// shared control session over it.
func (r *Runner) connectAgentLink(ctx context.Context) error {
	cfg := r.Config()
	if err := cfg.validateAgentLink(); err != nil {
		return err
	}
	session, err := agentlink.Dial(ctx, agentlink.ClientConfig{
		Address:    cfg.ControllerAddr,
		CertSHA256: cfg.ControllerCertSHA256,
		AgentID:    cfg.AgentID,
		Token:      cfg.AgentToken,
	})
	if err != nil {
		return err
	}
	r.setLiveAgentLinkSession(session)
	defer r.setLiveAgentLinkSession(nil)
	conn := newAgentlinkControlConn(session)
	return r.runControlSession(ctx, conn)
}

// setLiveAgentLinkSession records the session callbacks can reuse.
func (r *Runner) setLiveAgentLinkSession(session *agentlink.Session) {
	r.controlSessionMu.Lock()
	r.controlSessionLink = session
	r.controlSessionMu.Unlock()
}

// enrollAgentLink performs enrollment over the binary transport and persists
// the returned identity plus the certificate pin.
func (r *Runner) enrollAgentLink(ctx context.Context, addr, pin, enrollmentToken string) error {
	session, err := agentlink.Dial(ctx, agentlink.ClientConfig{
		Address:         addr,
		EnrollmentToken: enrollmentToken,
		Health:          mustEnrollmentHealth(r.Probe(true)),
		// Bootstrap: the panel passes the pin out of band, so the handshake
		// is validated against it directly.
		CertSHA256: pin,
	})
	if err != nil {
		return err
	}
	defer session.Close()
	var response agentlink.AuthEnrollResponse
	if len(session.AcceptPayload()) > 0 {
		if err := json.Unmarshal(session.AcceptPayload(), &response); err != nil {
			return err
		}
	}
	if response.AgentID == "" || response.AgentToken == "" {
		return fmt.Errorf("stealth enrollment returned no identity")
	}
	cfg := r.Config()
	cfg.ServerID = response.ServerID
	cfg.AgentID = response.AgentID
	cfg.AgentToken = response.AgentToken
	cfg.ConnectionAuditEnabled = response.ConnectionAuditEnabled
	cfg.ControllerAddr = addr
	cfg.ControllerCertSHA256 = session.CertPin()
	if err := r.saveAgentConfig(cfg); err != nil {
		return err
	}
	r.storeConfig(cfg)
	r.connectionAudit.setEnabled(cfg.ConnectionAuditEnabled)
	return nil
}

// controllerJSONOverTransport performs one callback as a transport RPC. The
// server bridges the request into the existing HTTP handler, so the response
// shapes are identical to the HTTP surface.
func (r *Runner) controllerJSONOverTransport(ctx context.Context, method, path string, headers http.Header, body any, out any, auth bool) error {
	if auth {
		if wait := r.controllerAuth.remaining(time.Now()); wait > 0 {
			return fmt.Errorf("controller rejected this agent identity; callbacks paused for %s", wait.Truncate(time.Second))
		}
	}
	var raw json.RawMessage
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = encoded
	}
	resp, err := r.transportRequest(ctx, path, raw, headers)
	if err != nil {
		return err
	}
	if auth {
		if resp.Status >= 300 {
			if code := agentIdentityCode(resp.Status, http.Header(resp.Headers), resp.Body); code != "" {
				r.controllerAuth.armWithResponse(time.Now(), http.StatusUnauthorized, http.Header(resp.Headers))
				return fmt.Errorf("controller rejected agent identity code=%s: %s", code, agentpresenceReason(code))
			}
		}
		if isControllerAuthRejection(resp.Status) {
			r.controllerAuth.armWithResponse(time.Now(), resp.Status, http.Header(resp.Headers))
		} else if resp.Status < 300 {
			r.controllerAuth.clear()
		}
	}
	if resp.Status >= 300 {
		return fmt.Errorf("controller returned %d %s", resp.Status, http.StatusText(resp.Status))
	}
	if out != nil && len(resp.Body) > 0 {
		return json.Unmarshal(resp.Body, out)
	}
	return nil
}

// transportRequest issues one RPC on the live session, dialing a short-lived
// one when no session is up (callbacks may fire between reconnects).
func (r *Runner) transportRequest(ctx context.Context, path string, body json.RawMessage, headers http.Header) (*agentlink.ResponseFrame, error) {
	cfg := r.Config()
	if strings.TrimSpace(cfg.ControllerAddr) == "" {
		return nil, errors.New("AgentLink is not configured; reinstall with a current Controller enrollment command")
	}
	if session := r.liveAgentLinkSession(); session != nil {
		resp, err := session.RequestWithHeaders(ctx, path, body, nil, headers)
		if err == nil || !errors.Is(err, agentlink.ErrClosed) || ctx.Err() != nil {
			return resp, err
		}
	}
	// No live session or the live control session closed mid-RPC: a short-lived
	// authenticated RPC session serves the callback so transient link flaps or
	// post-update reconnects do not lose task results.
	session, err := agentlink.Dial(ctx, agentlink.ClientConfig{
		Address:    cfg.ControllerAddr,
		CertSHA256: cfg.ControllerCertSHA256,
		AgentID:    cfg.AgentID,
		Token:      cfg.AgentToken,
		Purpose:    "rpc",
	})
	if err != nil {
		var authError *agentlink.AuthError
		if errors.As(err, &authError) {
			r.controllerAuth.armAgentLink(time.Now())
		}
		return nil, err
	}
	defer session.Close()
	go func() {
		_ = session.Run(func(map[string]json.RawMessage) {})
	}()
	return session.RequestWithHeaders(ctx, path, body, nil, headers)
}

// liveAgentLinkSession returns the current control-channel session when it is
// the binary transport, or nil.
func (r *Runner) liveAgentLinkSession() *agentlink.Session {
	r.controlSessionMu.Lock()
	defer r.controlSessionMu.Unlock()
	if r.controlSessionLink != nil {
		return r.controlSessionLink
	}
	return nil
}

func (r *Runner) dialTransportRPCSession(ctx context.Context) (*agentlink.Session, context.CancelFunc, error) {
	cfg := r.Config()
	session, err := agentlink.Dial(ctx, agentlink.ClientConfig{
		Address:    cfg.ControllerAddr,
		CertSHA256: cfg.ControllerCertSHA256,
		AgentID:    cfg.AgentID,
		Token:      cfg.AgentToken,
		Purpose:    "rpc",
	})
	if err != nil {
		return nil, nil, err
	}
	pingCtx, cancelPing := context.WithCancel(ctx)
	go func() { _ = session.Run(func(map[string]json.RawMessage) {}) }()
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pingCtx.Done():
				return
			case <-session.Closed():
				return
			case <-ticker.C:
				if err := session.Ping(); err != nil {
					return
				}
			}
		}
	}()
	return session, cancelPing, nil
}

// transportDownload fetches one release artifact over the binary transport
// in bounded chunks with resume and automatic session redial on transient
// disconnects, replacing the HTTP download path for all Agent layouts.
// Integrity stays end-to-end: the caller still verifies the signed manifest
// after assembly, exactly as with HTTP downloads.
func (r *Runner) transportDownload(ctx context.Context, sessionPtr **agentlink.Session, cancelPingPtr *context.CancelFunc, name, destination string, expectedSize, maxBytes int64) error {
	if expectedSize > 0 {
		if info, err := os.Stat(destination); err == nil && info.Size() == expectedSize {
			return nil // already complete from a previous attempt
		}
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	offset := int64(0)
	if info, err := os.Stat(destination); err == nil && info.Size() > 0 && (expectedSize <= 0 || info.Size() < expectedSize) {
		offset = info.Size()
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			return err
		}
	} else if err == nil && expectedSize > 0 && info.Size() > expectedSize {
		if err := file.Truncate(0); err != nil {
			return err
		}
	}
	const (
		chunkSize         = 1 << 20
		maxDownloadRedial = 4
	)
	redials := 0
	for {
		want := int64(chunkSize)
		if expectedSize > 0 && offset+want > expectedSize {
			want = expectedSize - offset
		}
		if want <= 0 {
			return nil
		}
		if *sessionPtr == nil {
			nextSession, nextCancel, dialErr := r.dialTransportRPCSession(ctx)
			if dialErr != nil {
				return dialErr
			}
			*sessionPtr = nextSession
			*cancelPingPtr = nextCancel
		}
		req := map[string]any{"stream": name, "offset": offset, "length": want}
		resp, err := (*sessionPtr).Request(ctx, "/download", req, nil)
		if err != nil {
			if ctx.Err() != nil || redials >= maxDownloadRedial {
				return err
			}
			var authErr *agentlink.AuthError
			if errors.As(err, &authErr) {
				return err
			}
			redials++
			if *cancelPingPtr != nil {
				(*cancelPingPtr)()
				*cancelPingPtr = nil
			}
			if *sessionPtr != nil {
				_ = (*sessionPtr).Close()
				*sessionPtr = nil
			}
			backoff := time.Duration(redials) * time.Second
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			continue
		}
		if resp.Status != 200 {
			return fmt.Errorf("transport download %s: %s", name, resp.Error)
		}
		var chunk []byte
		if len(resp.Body) > 0 {
			if err := json.Unmarshal(resp.Body, &chunk); err != nil {
				return err
			}
		}
		if len(chunk) == 0 {
			return nil // EOF
		}
		if offset+int64(len(chunk)) > maxBytes || (expectedSize > 0 && offset+int64(len(chunk)) > expectedSize) {
			return fmt.Errorf("transport download %s exceeded the signed size limit", name)
		}
		if _, err := file.Write(chunk); err != nil {
			return err
		}
		offset += int64(len(chunk))
		redials = 0
		if expectedSize > 0 && offset >= expectedSize {
			return nil
		}
	}
}

// downloadAndInstallSignedReleaseOverTransport is the stealth-mode update
// path: the same signed release, fetched over the binary transport instead
// of HTTP. Verification, staging, preflight, and atomic install are shared
// with the HTTP path.
func (r *Runner) downloadAndInstallSignedReleaseOverTransport(ctx context.Context, repo, expectedBuild string, targets signedReleaseTargets, stagingPrefix string) (releaseInstallOutcome, error) {
	var outcome releaseInstallOutcome
	ctx, cancel := context.WithTimeout(ctx, releaseUpdateTimeout)
	defer cancel()
	session, cancelPing, err := r.dialTransportRPCSession(ctx)
	if err != nil {
		return outcome, err
	}
	defer func() {
		if cancelPing != nil {
			cancelPing()
		}
		if session != nil {
			_ = session.Close()
		}
	}()
	// Stage next to the target binary when possible so large updates stay off
	// tiny /tmp tmpfs partitions and partial chunks can resume across retries.
	stagePrefix := strings.TrimSpace(stagingPrefix)
	if stagePrefix == "" {
		stagePrefix = ".oboard-update"
	}
	tmpDir := ""
	cleanTmpDir := true
	if dir := filepath.Dir(targets.Agent); dir != "" && dir != "." {
		candidate := filepath.Join(dir, stagePrefix+"-stage")
		if mkErr := os.MkdirAll(candidate, 0o700); mkErr == nil {
			tmpDir = candidate
			cleanTmpDir = false
		}
	}
	if tmpDir == "" {
		tmpDir, err = os.MkdirTemp("", strings.TrimPrefix(stagePrefix, ".")+"-stage.*")
		if err != nil {
			return outcome, err
		}
	}
	defer func() {
		if cleanTmpDir {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	// Always fetch a fresh manifest and signature so resumed binaries are
	// checked against the current release rather than a stale staging copy.
	manifestPath := filepath.Join(tmpDir, "release-manifest.json")
	signaturePath := filepath.Join(tmpDir, "release-manifest.json.sig")
	_ = os.Remove(manifestPath)
	_ = os.Remove(signaturePath)
	if err := r.transportDownload(ctx, &session, &cancelPing, "release-manifest.json", manifestPath, 0, maxReleaseManifestBytes); err != nil {
		return outcome, err
	}
	if err := r.transportDownload(ctx, &session, &cancelPing, "release-manifest.json.sig", signaturePath, 0, maxReleaseSignatureBytes); err != nil {
		return outcome, err
	}
	manifest, err := verifyDownloadedManifest(manifestPath, signaturePath, strings.TrimSpace(repo), strings.TrimSpace(expectedBuild))
	if err != nil {
		cleanTmpDir = true
		return outcome, err
	}
	// If the staging directory holds files from a different build, wipe them
	// before downloading so resume only reuses chunks from this exact build.
	buildMarkerPath := filepath.Join(tmpDir, ".build-marker")
	if prevBuild, err := os.ReadFile(buildMarkerPath); err != nil || strings.TrimSpace(string(prevBuild)) != manifest.Build {
		if entries, readErr := os.ReadDir(tmpDir); readErr == nil {
			for _, entry := range entries {
				name := entry.Name()
				if name == "release-manifest.json" || name == "release-manifest.json.sig" {
					continue
				}
				_ = os.RemoveAll(filepath.Join(tmpDir, name))
			}
		}
		_ = os.WriteFile(buildMarkerPath, []byte(manifest.Build), 0o600)
	}
	agentName := "oboard-agent-" + runtime.GOOS + "-" + runtime.GOARCH
	coreName := "oboard-sb-" + runtime.GOOS + "-" + runtime.GOARCH
	realmName := "oboard-realm-" + runtime.GOOS + "-" + runtime.GOARCH
	agentFile, err := validateManifestBinary(manifest, agentName, "agent")
	if err != nil {
		return outcome, err
	}
	coreFile, err := validateManifestBinary(manifest, coreName, "sb")
	if err != nil {
		return outcome, err
	}
	realmFile, err := validateManifestBinary(manifest, realmName, "realm")
	if err != nil {
		return outcome, err
	}
	for _, file := range []security.ReleaseManifestFile{agentFile, coreFile, realmFile} {
		if err := r.transportDownload(ctx, &session, &cancelPing, file.Name, filepath.Join(tmpDir, file.Name), file.Size, maxReleaseBinaryBytes); err != nil {
			return outcome, err
		}
	}
	if err := ctx.Err(); err != nil {
		return outcome, fmt.Errorf("release update stopped before verification: %w", err)
	}
	if err := VerifyReleaseFiles(manifestPath, signaturePath, tmpDir, runtime.GOOS, runtime.GOARCH, []string{agentName, coreName, realmName}); err != nil {
		cleanTmpDir = true
		return outcome, err
	}
	if err := ctx.Err(); err != nil {
		return outcome, fmt.Errorf("release update stopped before installation: %w", err)
	}
	if err := checkUpdateDiskBudget(targets, agentFile.Size, coreFile.Size, realmFile.Size); err != nil {
		return outcome, err
	}
	stagedAgent, err := stagedExecutable(tmpDir, agentName)
	if err != nil {
		return outcome, err
	}
	stagedCore, err := stagedExecutable(tmpDir, coreName)
	if err != nil {
		return outcome, err
	}
	stagedRealm, err := stagedExecutable(tmpDir, realmName)
	if err != nil {
		return outcome, err
	}
	if err := r.preflightRuntimeSecurityUpdate(stagedCore); err != nil {
		return outcome, err
	}
	state, note, err := r.preflightStagedCore(stagedCore, targets.ActiveConfig, coreCheckTimeout)
	outcome.CorePreflight = state
	outcome.CorePreflightNote = note
	if err != nil {
		return outcome, err
	}
	if err := r.installVerifiedReleaseWithProof(stagingPrefix, manifestPath, signaturePath, []stagedReleaseFile{
		{source: stagedAgent, target: targets.Agent},
		{source: stagedCore, target: targets.Core},
		{source: stagedRealm, target: targets.Realm},
	}); err != nil {
		return outcome, err
	}
	cleanTmpDir = true
	outcome.Manifest = manifest
	return outcome, nil
}

func mustEnrollmentHealth(health any) json.RawMessage {
	data, _ := json.Marshal(health)
	return data
}

func (cfg Config) validateAgentLink() error {
	host, port, err := net.SplitHostPort(cfg.ControllerAddr)
	portNumber, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || portNumber < 1 || portNumber > 65535 || host == "" || strings.ContainsAny(host, " /?#@\t\r\n") {
		return errors.New("AgentLink requires controller_addr (host:port); reinstall with a current Controller enrollment command")
	}
	pin, err := hex.DecodeString(cfg.ControllerCertSHA256)
	if err != nil || len(pin) != 32 || strings.ToLower(cfg.ControllerCertSHA256) != cfg.ControllerCertSHA256 {
		return errors.New("AgentLink requires a lowercase SHA-256 controller certificate pin")
	}
	return nil
}
