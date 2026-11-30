package agent

import (
	"context"
	"net/http"
	"os"
	"reflect"
	"time"

	"github.com/OboardProject/oboard-agent/internal/auditwire"
)

type auditCollectionPolicy = auditwire.CollectionPolicy

func (r *Runner) collectDiagnosticActivity(ctx context.Context) {
	if r.connectionAudit == nil {
		return
	}
	p := r.connectionAudit.collection.Load()
	if p == nil {
		return
	}
	now := r.connectionAudit.activityNow()
	if p.Mode == "diagnostic" && !now.Before(p.DiagnosticUntil) {
		resolved := *p
		resolved.Mode = p.BaseMode
		if resolved.Mode == "" {
			resolved.Mode = "light"
		}
		resolved.DiagnosticUserIDs = nil
		r.setAuditCollectionPolicy(&resolved)
		p = &resolved
	}
	if p.Mode == "standard" || p.Mode == "diagnostic" {
		_ = r.collectAndReportConnectionAudits(ctx)
	}
}

func (a *connectionAuditAccumulator) setCollectionPolicy(p auditCollectionPolicy) bool {
	if !p.Valid() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.collection.Load()
	if old != nil && (p.Revision < old.Revision || reflect.DeepEqual(*old, p)) {
		return false
	}
	p.DiagnosticUserIDs = append([]int64(nil), p.DiagnosticUserIDs...)
	a.collection.Store(&p)
	// Existing detail sessions reference generation-qualified keys and cannot
	// resume writing after a policy switch. Activity accounting is untouched.
	a.buckets = nil
	a.activeByIdentity = nil
	a.presenceStates = nil
	a.presenceEvents = nil
	a.generation++
	return true
}

func (r *Runner) setAuditCollectionPolicy(p *auditCollectionPolicy) {
	if p == nil {
		p = &auditCollectionPolicy{Mode: "light"}
		if r.connectionAudit != nil {
			if old := r.connectionAudit.collection.Load(); old != nil {
				p.Revision = old.Revision
			}
		}
	}
	if !p.Valid() {
		return
	}
	if r.connectionAudit != nil && p.Mode == "diagnostic" && !r.connectionAudit.activityNow().Before(p.DiagnosticUntil) {
		resolved := *p
		resolved.Mode = p.BaseMode
		if resolved.Mode == "" {
			resolved.Mode = "light"
		}
		resolved.DiagnosticUserIDs = nil
		p = &resolved
	}
	r.auditPolicyMu.Lock()
	defer r.auditPolicyMu.Unlock()
	changed := true
	if r.connectionAudit != nil {
		old := r.connectionAudit.collection.Load()
		if old != nil && p.Revision < old.Revision {
			return
		}
		changed = r.connectionAudit.setCollectionPolicy(*p)
	}
	if !changed && r.auditPolicySynced.Load() {
		return
	}
	if changed && p.Mode == "light" {
		r.connectionAuditMu.Lock()
		r.connectionAuditState = connectionAuditLocalState{}
		r.connectionAuditStateLoaded = false
		_ = os.Remove(r.connectionAuditStatePath())
		r.connectionAuditMu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.activityLocal(ctx, http.MethodPost, "/activity/config", p, nil); err == nil {
		r.auditPolicySynced.Store(true)
	} else {
		r.auditPolicySynced.Store(false)
	}
}
