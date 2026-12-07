package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/OboardProject/oboard-agent/internal/security"
	"github.com/OboardProject/oboard-agent/internal/version"
)

const (
	maxReleaseManifestBytes  = 1 << 20
	maxReleaseSignatureBytes = 16 << 10
	maxReleaseBinaryBytes    = 256 << 20
	releaseUpdateTimeout     = 4 * time.Minute
	releaseDownloadAttempts  = 3
)

var (
	errTooManyReleaseRedirects  = errors.New("too many release redirects")
	errReleaseRedirectDowngrade = errors.New("release redirect attempted to downgrade HTTPS")
)

type releaseDownloadPolicy struct {
	attempts    int
	retryDelays []time.Duration
}

var defaultReleaseDownloadPolicy = releaseDownloadPolicy{
	attempts:    releaseDownloadAttempts,
	retryDelays: []time.Duration{time.Second, 2 * time.Second},
}

type signedReleaseTargets struct {
	Agent string
	Core  string
	Realm string
	// ActiveConfig is the kernel configuration this node is serving right now.
	// The downloaded kernel is validated against it before any file on disk is
	// replaced. Empty disables the preflight.
	ActiveConfig string
}

// releaseInstallOutcome reports what a signed release installation actually did
// beyond replacing files, so the task result can record it.
type releaseInstallOutcome struct {
	Manifest security.ReleaseManifest
	// CorePreflight is validated, not_deployed, or skipped.
	CorePreflight     string
	CorePreflightNote string
}

const (
	corePreflightValidated   = "validated"
	corePreflightNotDeployed = "not_deployed"
	corePreflightSkipped     = "skipped"
)

// deletedExecutableSuffix is what Linux appends to /proc/self/exe once the
// running executable has been unlinked. An Agent that installed an update but
// has not restarted onto it yet reads its own path in this form, and rejecting
// that path would leave the stale process unable to install the update again.
const deletedExecutableSuffix = " (deleted)"

// osExecutable is a seam for tests. Production always resolves /proc/self/exe.
var osExecutable = os.Executable

func canonicalFilePath(path string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	return filepath.Abs(path)
}

func selfExecutablePath() (string, error) {
	path, err := osExecutable()
	if err != nil {
		return "", err
	}
	if _, statErr := os.Lstat(path); statErr != nil && strings.HasSuffix(path, deletedExecutableSuffix) {
		path = strings.TrimSuffix(path, deletedExecutableSuffix)
	}
	return canonicalFilePath(path)
}

func (r *Runner) signedReleaseTargets() (signedReleaseTargets, error) {
	agentPath, err := selfExecutablePath()
	if err != nil {
		return signedReleaseTargets{}, err
	}
	// In stealth mode the three binaries carry generated names from the
	// identity; an update must replace them in place so the layout survives.
	// In standard mode only the fixed names are accepted.
	stealthIdentity := r.Config().Stealth
	agentName := executableName("oboard-agent")
	coreName := executableName("oboard-sb")
	realmName := executableName(realmProcessName)
	if r.stealthOn() && stealthIdentity != nil {
		agentName = stealthIdentity.Identity.AgentName
		coreName = stealthIdentity.Identity.CoreName
		realmName = stealthIdentity.Identity.RealmName
	}
	if filepath.Base(agentPath) != agentName {
		return signedReleaseTargets{}, fmt.Errorf("refusing to update unexpected agent executable %s", agentPath)
	}
	corePath := strings.TrimSpace(r.coreBinary())
	if !filepath.IsAbs(corePath) {
		if resolved, lookupErr := exec.LookPath(corePath); lookupErr == nil {
			corePath = resolved
		} else {
			corePath = filepath.Join(filepath.Dir(agentPath), coreName)
		}
	}
	if resolved, err := filepath.EvalSymlinks(corePath); err == nil {
		corePath = resolved
	}
	if filepath.Base(corePath) != coreName {
		corePath = filepath.Join(filepath.Dir(corePath), coreName)
	}
	if !filepath.IsAbs(corePath) {
		return signedReleaseTargets{}, errors.New("resolved core update path is not absolute")
	}
	// realm ships beside the Agent and is never configurable, so it is always
	// installed next to the executable being replaced.
	realmPath := filepath.Join(filepath.Dir(agentPath), realmName)
	return signedReleaseTargets{
		Agent:        filepath.Clean(agentPath),
		Core:         filepath.Clean(corePath),
		Realm:        filepath.Clean(realmPath),
		ActiveConfig: r.statePath(singBoxConfigFile),
	}, nil
}

// updateStagingPrefix returns the dot-prefixed staging name prefix used for
// update sidecar files. Standard mode keeps the historical .oboard-update
// names; stealth mode derives an unremarkable prefix from the identity.
func (r *Runner) updateStagingPrefix() string {
	if r.stealthOn() && r.Config().Stealth != nil {
		return "." + r.Config().Stealth.Identity.StagingPrefix
	}
	return ".oboard-update"
}

func (r *Runner) downloadAndInstallSignedRelease(ctx context.Context, baseClient *http.Client, baseURL, repo, expectedBuild string, targets signedReleaseTargets, stagingPrefix string) (releaseInstallOutcome, error) {
	return r.downloadAndInstallSignedReleaseWithPolicy(ctx, baseClient, baseURL, repo, expectedBuild, targets, stagingPrefix, defaultReleaseDownloadPolicy)
}

func (r *Runner) downloadAndInstallSignedReleaseWithPolicy(ctx context.Context, baseClient *http.Client, baseURL, repo, expectedBuild string, targets signedReleaseTargets, stagingPrefix string, policy releaseDownloadPolicy) (releaseInstallOutcome, error) {
	var outcome releaseInstallOutcome
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return outcome, errors.New("invalid release base URL")
	}
	if targets.Agent == "" || targets.Core == "" || targets.Realm == "" ||
		!filepath.IsAbs(targets.Agent) || !filepath.IsAbs(targets.Core) || !filepath.IsAbs(targets.Realm) {
		return outcome, errors.New("release install targets must be absolute")
	}
	ctx, cancel := context.WithTimeout(ctx, releaseUpdateTimeout)
	defer cancel()
	client := releaseHTTPClient(baseClient, u.Scheme == "https")
	// Prefer staging in the target filesystem to avoid cross-FS peak duplication.
	stagingRoot := filepath.Dir(targets.Agent)
	protectedStagingDir, stagingErr := os.MkdirTemp(stagingRoot, stagingPrefix+"-")
	useStagingDir := stagingErr == nil
	var tmpDir string
	if useStagingDir {
		tmpDir = protectedStagingDir
		// Ensure 0700
		_ = os.Chmod(tmpDir, 0o700)
		defer os.RemoveAll(tmpDir)
	} else {
		tmpDir, err = os.MkdirTemp("", "oboard-signed-update.*")
		if err != nil {
			return outcome, err
		}
		defer os.RemoveAll(tmpDir)
	}

	manifestPath := filepath.Join(tmpDir, "release-manifest.json")
	signaturePath := filepath.Join(tmpDir, "release-manifest.json.sig")
	if err := downloadReleaseAssetUsingPolicy(ctx, client, baseURL+"/release-manifest.json", manifestPath, maxReleaseManifestBytes, nil, policy); err != nil {
		return outcome, err
	}
	if err := downloadReleaseAssetUsingPolicy(ctx, client, baseURL+"/release-manifest.json.sig", signaturePath, maxReleaseSignatureBytes, nil, policy); err != nil {
		return outcome, err
	}
	manifest, err := verifyDownloadedManifest(manifestPath, signaturePath, strings.TrimSpace(repo), strings.TrimSpace(expectedBuild))
	if err != nil {
		return outcome, err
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
		if err := downloadReleaseAssetUsingPolicy(ctx, client, baseURL+"/"+file.Name, filepath.Join(tmpDir, file.Name), maxReleaseBinaryBytes, &file, policy); err != nil {
			return outcome, err
		}
	}
	if err := ctx.Err(); err != nil {
		return outcome, fmt.Errorf("release update stopped before verification: %w", err)
	}
	if err := VerifyReleaseFiles(manifestPath, signaturePath, tmpDir, runtime.GOOS, runtime.GOARCH, []string{agentName, coreName, realmName}); err != nil {
		return outcome, err
	}
	if err := ctx.Err(); err != nil {
		return outcome, fmt.Errorf("release update stopped before installation: %w", err)
	}
	// Disk preflight before committing to filesystem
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
	// The downloaded kernel is validated against the configuration this node is
	// serving right now, while nothing on disk has been replaced yet. Doing it
	// after installation is what leaves a node running its old working kernel
	// with an incompatible executable staged for the next restart.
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
		{source: stagedAgent, target: targets.Agent}, {source: stagedCore, target: targets.Core}, {source: stagedRealm, target: targets.Realm},
	}); err != nil {
		return outcome, err
	}
	outcome.Manifest = manifest
	return outcome, nil
}

// coreCheckTimeout bounds `oboard-sb -check` on a staged binary. Validation is
// pure parsing and never reaches the network, so a long stall is itself a
// signal rather than a slow but healthy check.
const coreCheckTimeout = 30 * time.Second

// preflightStagedCore runs the downloaded kernel against the live configuration
// before the update is committed.
//
// Only a verdict from the binary is treated as fatal: an ExitError means the
// kernel parsed the configuration and rejected it, so installing it would arm a
// broken restart. Anything else (the staged file cannot be executed on this
// filesystem, the check times out) yields no verdict, and blocking every update
// on that would be worse than proceeding — those cases are reported as skipped
// so the task result shows the update was not preflighted.
func (r *Runner) preflightStagedCore(stagedCore, configPath string, timeout time.Duration) (string, string, error) {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return corePreflightNotDeployed, "no active kernel configuration path", nil
	}
	info, err := os.Stat(configPath)
	if err != nil || info.Size() == 0 {
		// Nothing is deployed yet. The first apply validates before it writes.
		return corePreflightNotDeployed, "no kernel configuration is deployed yet", nil
	}
	if err := os.Chmod(stagedCore, 0o700); err != nil {
		return corePreflightSkipped, "staged kernel is not executable: " + err.Error(), nil
	}
	if note, ok := corePreflightMemoryShortfall(); !ok {
		return corePreflightSkipped, note, nil
	}
	checkArgs := []string{"-check", "-config", configPath}
	if keyPath := r.stealthKeyPath(); keyPath != "" {
		checkArgs = append(checkArgs, "-key", keyPath)
	}
	runErr := runCommand(timeout, stagedCore, checkArgs...)
	if runErr == nil {
		return corePreflightValidated, "", nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return corePreflightSkipped, "", fmt.Errorf("downloaded kernel rejected the active configuration; update aborted before any file was replaced: %w", runErr)
	}
	return corePreflightSkipped, "staged kernel could not be validated: " + runErr.Error(), nil
}

// corePreflightMinHeadroomBytes is the cgroup headroom the preflight needs.
// The check starts a second kernel process beside the one already serving
// traffic, and that peer parses the whole active configuration before it exits.
// On a memory-capped node the pair can cross the limit, and the cgroup OOM
// killer then picks a victim by RSS — routinely the Agent itself, which dies
// without writing anything and, on a service manager with no supervisor, never
// comes back. Losing the preflight costs one verdict; losing the Agent costs
// the whole node.
const corePreflightMinHeadroomBytes = 96 << 20

// corePreflightMemoryShortfall reports whether the cgroup has room to run the
// staged kernel beside the live one. An unknown limit is not a shortfall: a
// node without a cgroup memory cap is bounded by host memory, where this
// failure mode does not apply, and refusing to preflight there would weaken
// every ordinary update for nothing.
func corePreflightMemoryShortfall() (string, bool) {
	return corePreflightMemoryVerdict(detectedCgroupMemoryLimit(), detectedCgroupMemoryUsage())
}

// corePreflightMemoryVerdict is the decision itself, separated from reading the
// cgroup so it can be exercised without one.
func corePreflightMemoryVerdict(limit int64, usage uint64) (string, bool) {
	if limit <= 0 {
		return "", true
	}
	if usage == 0 || uint64(limit) <= usage {
		return fmt.Sprintf("skipped the staged-kernel preflight: cgroup memory usage could not be trusted (limit=%d current=%d)", limit, usage), false
	}
	headroom := uint64(limit) - usage
	if headroom < corePreflightMinHeadroomBytes {
		return fmt.Sprintf("skipped the staged-kernel preflight: only %d bytes of cgroup memory headroom, below the %d required to run a second kernel beside the live one", headroom, uint64(corePreflightMinHeadroomBytes)), false
	}
	return "", true
}

func checkUpdateDiskBudget(targets signedReleaseTargets, sizes ...int64) error {
	// Estimate required: new binaries + reserve
	profile := StorageProfileStandard
	// Try to infer profile from state dir if available via filesystem check
	stats, err := filesystemStats(filepath.Dir(targets.Agent))
	if err != nil {
		return nil // best effort, don't block
	}
	// Tiny/small detection based on total
	if stats.TotalBytes <= 1<<30 || stats.AvailableBytes <= 256<<20 {
		profile = StorageProfileTiny
	} else if stats.TotalBytes <= 4<<30 || stats.AvailableBytes <= 1<<30 {
		profile = StorageProfileSmall
	}
	var reserve uint64
	switch profile {
	case StorageProfileTiny:
		reserve = 32 << 20
		if stats.TotalBytes/20 > reserve {
			reserve = stats.TotalBytes / 20
		}
	case StorageProfileSmall:
		reserve = 64 << 20
		if stats.TotalBytes/20 > reserve {
			reserve = stats.TotalBytes / 20
		}
	default:
		reserve = 128 << 20
		if stats.TotalBytes/20 > reserve {
			reserve = stats.TotalBytes / 20
		}
	}
	total := int64(0)
	for _, size := range sizes {
		if size > 0 {
			total += size
		}
	}
	required := uint64(total)
	available := stats.AvailableBytes
	if available < required+reserve {
		return &InsufficientSpaceError{
			Required:  required,
			Reserve:   reserve,
			Available: available,
			Total:     stats.TotalBytes,
		}
	}
	return nil
}

type InsufficientSpaceError struct {
	Required  uint64
	Reserve   uint64
	Available uint64
	Total     uint64
}

func (e *InsufficientSpaceError) Error() string {
	return "insufficient disk space"
}

func releaseHTTPClient(base *http.Client, requireHTTPS bool) *http.Client {
	client := &http.Client{Timeout: 2 * time.Minute}
	if base != nil {
		client.Transport = base.Transport
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errTooManyReleaseRedirects
		}
		if requireHTTPS && req.URL.Scheme != "https" {
			return errReleaseRedirectDowngrade
		}
		return nil
	}
	return client
}

func downloadReleaseAsset(ctx context.Context, client *http.Client, rawURL, path string, maxBytes int64, expected *security.ReleaseManifestFile) error {
	return downloadReleaseAssetUsingPolicy(ctx, client, rawURL, path, maxBytes, expected, defaultReleaseDownloadPolicy)
}

func downloadReleaseAssetUsingPolicy(ctx context.Context, client *http.Client, rawURL, path string, maxBytes int64, expected *security.ReleaseManifestFile, policy releaseDownloadPolicy) error {
	err := downloadReleaseAssetWithPolicy(ctx, client, rawURL, path, maxBytes, expected, policy)
	if err == nil || expected == nil || ctx.Err() != nil {
		return err
	}
	u, parseErr := url.Parse(rawURL)
	if parseErr != nil || !strings.Contains(u.Path, "/downloads/") || u.Query().Get("source") == "controller" {
		return err
	}
	query := u.Query()
	query.Set("source", "controller")
	u.RawQuery = query.Encode()
	_ = os.Remove(path)
	return downloadReleaseAssetWithPolicy(ctx, client, u.String(), path, maxBytes, expected, policy)
}

func downloadReleaseAssetWithPolicy(ctx context.Context, client *http.Client, rawURL, path string, maxBytes int64, expected *security.ReleaseManifestFile, policy releaseDownloadPolicy) error {
	name := filepath.Base(path)
	attempts := policy.attempts
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		retryable, err := downloadReleaseAssetOnce(ctx, client, rawURL, path, maxBytes, expected)
		if err == nil {
			return nil
		}
		lastErr = err
		if ctxErr := ctx.Err(); ctxErr != nil {
			_ = os.Remove(path)
			return fmt.Errorf("download %s stopped after %d attempts: %w", name, attempt, ctxErr)
		}
		if !retryable {
			_ = os.Remove(path)
			return fmt.Errorf("download %s: %w", name, err)
		}
		if attempt == attempts {
			break
		}
		delay := time.Duration(0)
		if attempt-1 < len(policy.retryDelays) {
			delay = policy.retryDelays[attempt-1]
		}
		if err := waitReleaseRetry(ctx, delay); err != nil {
			_ = os.Remove(path)
			return fmt.Errorf("download %s stopped after %d attempts: %w", name, attempt, err)
		}
	}
	_ = os.Remove(path)
	return fmt.Errorf("download %s failed after %d attempts: %w", name, attempts, lastErr)
}

func downloadReleaseAssetOnce(ctx context.Context, client *http.Client, rawURL, path string, maxBytes int64, expected *security.ReleaseManifestFile) (bool, error) {
	resumeAt := int64(0)
	if expected != nil {
		if info, err := os.Stat(path); err == nil {
			if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() >= expected.Size {
				_ = os.Remove(path)
			} else {
				resumeAt = info.Size()
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, err
	}
	if resumeAt > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", resumeAt))
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, errTooManyReleaseRedirects) || errors.Is(err, errReleaseRedirectDowngrade) {
			return false, err
		}
		return true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && !(resumeAt > 0 && resp.StatusCode == http.StatusPartialContent) {
		return retryableReleaseStatus(resp.StatusCode), fmt.Errorf("returned %s", resp.Status)
	}
	if resumeAt > 0 && resp.StatusCode == http.StatusPartialContent && !validReleaseContentRange(resp.Header.Get("Content-Range"), resumeAt, expected.Size) {
		_ = os.Remove(path)
		return true, errors.New("resume response has an invalid content range")
	}
	if resumeAt > 0 && resp.StatusCode == http.StatusOK {
		// A compliant origin may ignore Range. Restart safely from byte zero
		// instead of appending a second full copy to the partial file.
		resumeAt = 0
	}
	if resp.ContentLength > maxBytes {
		return false, errors.New("response exceeds size limit")
	}
	if expected != nil && resp.ContentLength >= 0 && resp.ContentLength != expected.Size-resumeAt {
		return true, fmt.Errorf("response length %d does not match remaining signed size %d", resp.ContentLength, expected.Size-resumeAt)
	}
	// #nosec G304 -- path is a fixed file inside a newly created private update directory.
	flags := os.O_CREATE | os.O_WRONLY
	if resumeAt > 0 {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return false, err
	}
	complete := false
	keepPartial := false
	defer func() {
		_ = f.Close()
		if !complete && !keepPartial {
			_ = os.Remove(path)
		}
	}()
	readLimit := maxBytes - resumeAt
	if expected != nil && expected.Size < readLimit {
		readLimit = expected.Size - resumeAt
	}
	written, copyErr := io.Copy(f, io.LimitReader(resp.Body, readLimit+1))
	closeErr := f.Close()
	if copyErr != nil {
		var pathErr *os.PathError
		retryable := !errors.As(copyErr, &pathErr)
		keepPartial = retryable && expected != nil && resumeAt+written < expected.Size
		return retryable, copyErr
	}
	if closeErr != nil {
		return false, closeErr
	}
	if written > readLimit && expected != nil {
		return true, fmt.Errorf("response exceeds signed size %d", expected.Size)
	}
	if written > maxBytes {
		return false, errors.New("response exceeds size limit")
	}
	if resp.ContentLength >= 0 && written != resp.ContentLength {
		keepPartial = expected != nil && resumeAt+written < expected.Size
		return true, fmt.Errorf("received %d of %d bytes", written, resp.ContentLength)
	}
	if expected != nil {
		if resumeAt+written < expected.Size {
			keepPartial = true
			return true, fmt.Errorf("received %d of %d signed bytes", resumeAt+written, expected.Size)
		}
		sha, size, err := security.SHA256File(path)
		if err != nil {
			return false, err
		}
		if size != expected.Size || sha != expected.SHA256 {
			return true, fmt.Errorf("downloaded file does not match signed size or checksum")
		}
	}
	complete = true
	return false, nil
}

func validReleaseContentRange(value string, start, total int64) bool {
	value = strings.TrimSpace(value)
	var gotStart, gotEnd, gotTotal int64
	if n, err := fmt.Sscanf(value, "bytes %d-%d/%d", &gotStart, &gotEnd, &gotTotal); err != nil || n != 3 {
		return false
	}
	return value == fmt.Sprintf("bytes %d-%d/%d", gotStart, gotEnd, gotTotal) && gotStart == start && gotEnd == total-1 && gotTotal == total
}

func retryableReleaseStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooEarly || status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
}

func waitReleaseRetry(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func verifyDownloadedManifest(manifestPath, signaturePath, repo, expectedBuild string) (security.ReleaseManifest, error) {
	// #nosec G304 -- both paths are fixed names inside the private update directory.
	b, err := os.ReadFile(manifestPath)
	if err != nil {
		return security.ReleaseManifest{}, err
	}
	var manifest security.ReleaseManifest
	if err := json.Unmarshal(b, &manifest); err != nil {
		return security.ReleaseManifest{}, err
	}
	// #nosec G304 -- both paths are fixed names inside the private update directory.
	sig, err := os.ReadFile(signaturePath)
	if err != nil {
		return security.ReleaseManifest{}, err
	}
	signature := strings.TrimSpace(string(sig))
	if version.ReleasePublicKey == "" || signature == "" {
		if !(version.IsDev() && security.EnvBool("OBOARD_ALLOW_UNSIGNED_DEV_UPDATE", false)) {
			return security.ReleaseManifest{}, errors.New("release manifest is unsigned or release public key is missing")
		}
	} else if err := security.VerifyReleaseManifest(manifest, signature, version.ReleasePublicKey); err != nil {
		return security.ReleaseManifest{}, err
	}
	if repo != "" && manifest.Repo != repo {
		return security.ReleaseManifest{}, fmt.Errorf("release manifest repo %q does not match %q", manifest.Repo, repo)
	}
	if expectedBuild != "" && manifest.Build != expectedBuild {
		return security.ReleaseManifest{}, fmt.Errorf("release build %q does not match expected build %q", manifest.Build, expectedBuild)
	}
	return manifest, nil
}

func validateManifestBinary(manifest security.ReleaseManifest, name, component string) (security.ReleaseManifestFile, error) {
	for _, file := range manifest.Files {
		if file.Name != name || file.OS != runtime.GOOS || file.Arch != runtime.GOARCH {
			continue
		}
		if file.Component != component || file.Size <= 0 || file.Size > maxReleaseBinaryBytes {
			return security.ReleaseManifestFile{}, fmt.Errorf("release manifest has invalid metadata for %s", name)
		}
		return file, nil
	}
	return security.ReleaseManifestFile{}, fmt.Errorf("release manifest does not contain %s", name)
}

type stagedReleaseFile struct {
	source string
	target string
	stage  string
	backup string
	hadOld bool
	linked bool
}

func (r *Runner) installVerifiedReleaseFiles(stagingPrefix string, items []stagedReleaseFile) error {
	cleaned := map[string]bool{}
	for _, item := range items {
		dir := filepath.Dir(item.target)
		if cleaned[dir] {
			continue
		}
		cleaned[dir] = true
		r.removeStaleReleaseSidecars(dir, stagingPrefix)
	}
	for i := range items {
		// #nosec G301 -- executable installation directories must remain searchable; files are installed atomically with 0755.
		if err := os.MkdirAll(filepath.Dir(items[i].target), 0o755); err != nil {
			return err
		}
		stage, err := copyReleaseFileBeside(items[i].source, items[i].target, stagingPrefix+"-new.*")
		if err != nil {
			cleanupStagedReleaseFiles(items)
			return err
		}
		items[i].stage = stage
		if err := preserveExistingReleaseFile(&items[i], stagingPrefix); err != nil {
			cleanupStagedReleaseFiles(items)
			return err
		}
	}
	if err := commitStagedReleaseFiles(items); err != nil {
		cleanupStagedReleaseFiles(items)
		return err
	}
	cleanupStagedReleaseFiles(items)
	return nil
}

// stagedExecutable gives a verified download the platform executable suffix
// so it can be run before installation. Release asset names carry no suffix.
func stagedExecutable(dir, name string) (string, error) {
	path := filepath.Join(dir, name)
	if executableSuffix == "" {
		return path, nil
	}
	target := path + executableSuffix
	_ = os.Remove(target)
	if err := os.Rename(path, target); err != nil {
		return "", err
	}
	return target, nil
}

func preserveExistingReleaseFile(item *stagedReleaseFile, stagingPrefix string) error {
	if _, err := os.Stat(item.target); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	backup, err := reservedTempPath(filepath.Dir(item.target), stagingPrefix+"-backup.*")
	if err != nil {
		return err
	}
	item.backup = backup
	item.hadOld = true
	// A running Windows image can be renamed but never replaced, so a hard
	// link would leave commit renaming onto a busy file. Windows always takes
	// the rename path below.
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := os.Link(item.target, backup); err == nil {
		item.linked = true
		return nil
	}
	// Hard links are unavailable on some filesystems. Commit will rename the
	// live file onto this reserved path instead of cloning it.
	return nil
}

func commitStagedReleaseFiles(items []stagedReleaseFile) error {
	for i := range items {
		if err := commitStagedReleaseFile(&items[i]); err != nil {
			restoreStagedReleaseFiles(items[:i])
			return err
		}
	}
	return nil
}

func commitStagedReleaseFile(item *stagedReleaseFile) error {
	if item.hadOld && !item.linked {
		if err := os.Rename(item.target, item.backup); err != nil {
			return err
		}
	}
	if err := os.Rename(item.stage, item.target); err != nil {
		if item.hadOld && !item.linked {
			_ = os.Rename(item.backup, item.target)
		}
		return err
	}
	item.stage = ""
	return nil
}

func restoreStagedReleaseFiles(items []stagedReleaseFile) {
	for _, item := range items {
		if item.hadOld {
			_ = os.Rename(item.backup, item.target)
			continue
		}
		_ = os.Remove(item.target)
	}
}

func reservedTempPath(dir, pattern string) (string, error) {
	out, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	name := out.Name()
	if err := out.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	if err := os.Remove(name); err != nil {
		return "", err
	}
	return name, nil
}

func copyReleaseFileBeside(source, target, pattern string) (string, error) {
	// #nosec G304 -- source is a verified file in the private update directory or an existing fixed binary target.
	in, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(target), pattern)
	if err != nil {
		return "", wrapNoSpace(err, filepath.Base(target))
	}
	name := out.Name()
	ok := false
	defer func() {
		_ = out.Close()
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if _, err := io.Copy(out, in); err != nil {
		return "", wrapNoSpace(err, filepath.Base(target))
	}
	if err := out.Chmod(0o755); err != nil {
		return "", err
	}
	if err := out.Sync(); err != nil {
		return "", wrapNoSpace(err, filepath.Base(target))
	}
	if err := out.Close(); err != nil {
		return "", wrapNoSpace(err, filepath.Base(target))
	}
	ok = true
	return name, nil
}

func wrapNoSpace(err error, name string) error {
	if err == nil || !isNoSpaceError(err) {
		return err
	}
	return fmt.Errorf("not enough disk space to stage %s: %w", name, err)
}

func isNoSpaceError(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

func (r *Runner) removeStaleReleaseSidecars(dir, stagingPrefix string) {
	dir = filepath.Clean(dir)
	if dir == "" || dir == "." {
		return
	}
	prefixes := []string{stagingPrefix + "-new.*", stagingPrefix + "-backup.*"}
	if stagingPrefix != ".oboard-update" {
		// Clean up sidecars left by an older standard-mode update too.
		prefixes = append(prefixes, ".oboard-update-new.*", ".oboard-update-backup.*")
	}
	for _, pattern := range prefixes {
		matches, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			continue
		}
		for _, match := range matches {
			if filepath.Dir(match) != dir {
				continue
			}
			_ = os.RemoveAll(match)
		}
	}
}

func cleanupStagedReleaseFiles(items []stagedReleaseFile) {
	for _, item := range items {
		if item.stage != "" {
			_ = os.Remove(item.stage)
		}
		if item.backup != "" {
			_ = os.Remove(item.backup)
		}
	}
}
