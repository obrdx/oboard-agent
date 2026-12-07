package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/version"
)

// Installing an Agent release and restarting onto it are two separate steps: the
// task replaces the executable, and the restart is armed once the Controller has
// acknowledged the result. An update is also when the control link is most
// likely to drop, so the two can come apart and leave this process serving from
// an unlinked inode with nothing left to move it forward. The helpers here close
// that gap by treating the executable on disk, not the task outcome, as the
// authority on which build should be running.

// parseAgentBuildIdentity extracts the build and commit an Agent executable
// reports through -version.
func parseAgentBuildIdentity(out string) (build string, commit string, err error) {
	trimmed := strings.TrimSpace(out)
	open := strings.Index(trimmed, "(")
	end := strings.LastIndex(trimmed, ")")
	if open < 0 || end <= open {
		return "", "", errors.New("agent version output carries no build identity")
	}
	for _, field := range strings.Split(trimmed[open+1:end], ",") {
		field = strings.TrimSpace(field)
		switch {
		case strings.HasPrefix(field, "build "):
			build = strings.TrimSpace(strings.TrimPrefix(field, "build "))
		case strings.HasPrefix(field, "commit "):
			commit = strings.TrimSpace(strings.TrimPrefix(field, "commit "))
		}
	}
	if build == "" && commit == "" {
		return "", "", errors.New("agent version output carries no build identity")
	}
	return build, commit, nil
}

func readAgentBuildIdentity(binary string, timeout time.Duration) (string, string, error) {
	out, err := commandOutput(timeout, binary, "-version")
	if err != nil {
		return "", "", err
	}
	return parseAgentBuildIdentity(out)
}

// sameAgentBuild compares two Agent build identities. An identity that carries
// neither a build nor a commit is no evidence at all, so it never counts as
// drift: restarting on a guess would be worse than staying on a stale build.
func sameAgentBuild(build, commit, otherBuild, otherCommit string) bool {
	build, commit = strings.TrimSpace(build), strings.TrimSpace(commit)
	otherBuild, otherCommit = strings.TrimSpace(otherBuild), strings.TrimSpace(otherCommit)
	if (build == "" && commit == "") || (otherBuild == "" && otherCommit == "") {
		return true
	}
	if build != otherBuild {
		return false
	}
	if commit != "" && otherCommit != "" {
		return commit == otherCommit
	}
	return true
}

const installedAgentBuildReconcileInterval = 60 * time.Second

func (r *Runner) startInstalledAgentBuildLoop(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(installedAgentBuildReconcileInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.reconcileInstalledAgentBuild()
			}
		}
	}()
}

// reconcileInstalledAgentBuild arms a restart when this process is not running
// the Agent executable that is currently installed. Development builds share the
// "dev" build tag, so the commit is what separates them.
func (r *Runner) reconcileInstalledAgentBuild() {
	targets, err := r.signedReleaseTargets()
	if err != nil {
		return
	}
	build, commit, err := r.readCachedAgentBuildIdentity(targets.Agent)
	if err != nil {
		// An executable that cannot report itself is not evidence of drift.
		return
	}
	if sameAgentBuild(build, commit, version.Build, version.Commit) {
		return
	}
	log.Printf("agent runs build %s commit %s but %s carries build %s commit %s; restarting onto the installed build",
		version.Build, version.Commit, targets.Agent, build, commit)
	if err := r.scheduleAgentRestart(); err != nil {
		log.Printf("restart agent onto the installed build: %v", err)
	}
}

func (r *Runner) readCachedAgentBuildIdentity(binary string) (string, string, error) {
	info, statErr := os.Stat(binary)
	if statErr == nil {
		r.installedBuildMu.Lock()
		if r.installedBuildPath == binary && r.installedBuildModTime.Equal(info.ModTime()) && r.installedBuildSize == info.Size() && (r.installedBuild != "" || r.installedCommit != "") {
			build, commit := r.installedBuild, r.installedCommit
			r.installedBuildMu.Unlock()
			return build, commit, nil
		}
		r.installedBuildMu.Unlock()
	}
	build, commit, err := readAgentBuildIdentity(binary, r.commandTimeout())
	if err != nil {
		return "", "", err
	}
	if statErr == nil {
		r.installedBuildMu.Lock()
		r.installedBuildPath = binary
		r.installedBuildModTime = info.ModTime()
		r.installedBuildSize = info.Size()
		r.installedBuild = build
		r.installedCommit = commit
		r.installedBuildMu.Unlock()
	}
	return build, commit, nil
}

// windowsAgentRestartScript renders the detached PowerShell restart script for
// a Windows SCM service. It stops the service, waits until SCM reports Stopped,
// retries Start-Service across transient SCM contention, and appends errors to
// logPath instead of failing silently.
func windowsAgentRestartScript(service, logPath string) string {
	esc := func(s string) string { return strings.ReplaceAll(s, "'", "''") }
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$svc = '%s'
$log = '%s'
function Write-RestartLog($msg) {
  if ($log) {
    try { Add-Content -LiteralPath $log -Value ("$(Get-Date -Format 'yyyy/MM/dd HH:mm:ss') windows-restart: " + $msg) -Encoding UTF8 } catch {}
  }
}
try {
  Start-Sleep -Seconds 5
  $s = Get-Service -Name $svc -ErrorAction Stop
  if ($s.Status -ne 'Stopped') {
    Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    $deadline = (Get-Date).AddSeconds(60)
    do {
      Start-Sleep -Milliseconds 500
      $s.Refresh()
    } while ($s.Status -ne 'Stopped' -and (Get-Date) -lt $deadline)
    if ($s.Status -ne 'Stopped') {
      Write-RestartLog "service $svc did not stop cleanly within 60s (status=$($s.Status)); retrying sc.exe stop"
      & sc.exe stop $svc | Out-Null
      $deadline2 = (Get-Date).AddSeconds(20)
      do {
        Start-Sleep -Milliseconds 500
        $s.Refresh()
      } while ($s.Status -ne 'Stopped' -and (Get-Date) -lt $deadline2)
    }
  }
  for ($attempt = 1; $attempt -le 5; $attempt++) {
    try {
      Start-Service -Name $svc -ErrorAction Stop
    } catch {
      Write-RestartLog "start attempt $attempt failed: $($_.Exception.Message)"
    }
    $startDeadline = (Get-Date).AddSeconds(15)
    do {
      $s.Refresh()
      if ($s.Status -eq 'Running') { exit 0 }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $startDeadline)
    Start-Sleep -Seconds 2
  }
  Write-RestartLog "service $svc did not reach Running after 5 attempts (status=$($s.Status))"
  exit 1
} catch {
  Write-RestartLog "restart failed: $($_.Exception.Message)"
  exit 1
}`, esc(service), esc(logPath))
}
