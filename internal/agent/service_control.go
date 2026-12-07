package agent

import (
	"errors"
	"strings"
	"time"
)

// resolveManagedService maps either a canonical unit alias ("oboard-agent",
// "oboard-sb") or this installation's active stealth unit name onto the real
// service name managed by the host service manager.
func (r *Runner) resolveManagedService(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	agentSvc := r.agentService()
	coreSvc := r.coreService()
	switch name {
	case "oboard-agent", agentSvc:
		return agentSvc, true
	case "oboard-sb", coreSvc:
		return coreSvc, true
	default:
		return "", false
	}
}

// allowedManagedService reports whether name is one of this installation's
// managed units. In stealth mode the two units carry generated identity
// names, so the configured names are accepted alongside the fixed ones.
func (r *Runner) allowedManagedService(name string) bool {
	_, ok := r.resolveManagedService(name)
	return ok
}

func (r *Runner) managedServiceStatus(name string) (map[string]any, error) {
	manager := detectServiceManager()
	if name == "" || name == "all" {
		agent, _ := inspectManagedService(manager, r.agentService())
		core, _ := inspectManagedService(manager, r.coreService())
		return map[string]any{"manager": manager, "agent": agent, "core": core}, nil
	}
	resolved, ok := r.resolveManagedService(name)
	if !ok {
		return nil, errors.New("service is not an OBoard managed unit")
	}
	status, err := inspectManagedService(manager, resolved)
	return map[string]any{"manager": manager, "service": resolved, "status": status}, err
}

func (r *Runner) restartManagedService(name string) (map[string]any, error) {
	resolved, ok := r.resolveManagedService(name)
	if !ok {
		return nil, errors.New("service is not an OBoard managed unit")
	}
	manager := detectServiceManager()
	if resolved == r.coreService() {
		lock, err := r.acquireHostCoreLock(hostCoreLockWait)
		if err != nil {
			return nil, err
		}
		defer lock.release()
		r.coreLifecycleMu.Lock()
		defer r.coreLifecycleMu.Unlock()
		if err := stopManagedService(manager, resolved); err != nil {
			return nil, err
		}
		if err := startManagedService(manager, resolved); err != nil {
			return nil, err
		}
		return map[string]any{"accepted": true, "service": resolved, "manager": manager}, nil
	}
	if err := r.scheduleAgentRestart(); err != nil {
		return nil, err
	}
	return map[string]any{"accepted": true, "service": resolved, "manager": manager, "deferred": true}, nil
}

func inspectManagedService(manager, name string) (string, error) {
	if err := managedServiceActive(manager, name); err != nil {
		return "inactive", err
	}
	return "active", nil
}

// windowsServiceAction runs a local management console action on an SCM
// service.
func windowsServiceAction(action, service string) error {
	switch action {
	case "start":
		return windowsServiceStart(service, 20*time.Second)
	case "stop":
		return windowsServiceStop(service, 20*time.Second)
	case "restart":
		return windowsServiceRestart(service, 20*time.Second)
	default:
		return errors.New("unsupported service action")
	}
}
