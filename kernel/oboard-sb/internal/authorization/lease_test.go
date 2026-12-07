package authorization

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLeasePersistsRevocationAcrossRenewalReplayAndRestart(t *testing.T) {
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "authorization.json")
	grant := &Lease{Revision: 1, IssuedAt: now.Format(time.RFC3339Nano), Grants: map[string]string{"old": now.Add(MaxLifetime).Format(time.RFC3339Nano)}}
	store := NewStore(path, nil)
	if err := store.Update(grant); err != nil {
		t.Fatal(err)
	}
	if !store.Allows("old", now) || store.Allows("missing", now) {
		t.Fatal("incorrect admission")
	}
	renewed := clone(grant)
	renewed.IssuedAt = now.Add(time.Second).Format(time.RFC3339Nano)
	renewed.Grants["old"] = now.Add(MaxLifetime + time.Second).Format(time.RFC3339Nano)
	if err := store.Update(renewed); err != nil {
		t.Fatal(err)
	}
	revoked := &Lease{Revision: 2, IssuedAt: now.Add(2 * time.Second).Format(time.RFC3339Nano), Grants: map[string]string{}}
	if err := store.Update(revoked); err != nil {
		t.Fatal(err)
	}
	store = NewStore(path, nil)
	for _, old := range []*Lease{grant, renewed, nil} {
		if err := store.Update(old); err != nil {
			t.Fatal(err)
		}
	}
	if store.Allows("old", now.Add(3*time.Second)) {
		t.Fatal("replay restored revoked authorization")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mode=%v", info.Mode())
	}
	conflict := clone(revoked)
	conflict.Grants["old"] = now.Add(MaxLifetime).Format(time.RFC3339Nano)
	if store.Update(conflict) == nil {
		t.Fatal("accepted conflicting snapshot identity")
	}
}

func TestLeaseAbsoluteDeadlineAndCorruptStateFailClosed(t *testing.T) {
	now := time.Now().UTC()
	lease := &Lease{Revision: 1, IssuedAt: now.Format(time.RFC3339Nano), Grants: map[string]string{"key": now.Add(MaxLifetime).Format(time.RFC3339Nano)}}
	for _, at := range []time.Time{now.Add(-time.Nanosecond), now.Add(MaxLifetime), now.Add(time.Hour)} {
		if lease.Allows("key", at) {
			t.Fatalf("allowed at %v", at)
		}
	}
	lease.Grants["key"] = now.Add(MaxLifetime + time.Nanosecond).Format(time.RFC3339Nano)
	if lease.Validate() == nil {
		t.Fatal("accepted excessive lifetime")
	}
	path := filepath.Join(t.TempDir(), "authorization.json")
	if err := os.WriteFile(path, []byte("invalid-json"), 0600); err != nil {
		t.Fatal(err)
	}
	store := NewStore(path, nil)
	if store.Allows("key", now) {
		t.Fatal("corrupt state authorized")
	}
	if store.Update(nil) == nil {
		t.Fatal("corrupt state silently reset")
	}
}

func TestLeaseSequenceOrdersRenewalsAndDenyWatermarkSurvivesRestart(t *testing.T) {
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "authorization.json")
	store := NewStore(path, nil)
	first := &Lease{Revision: 3, Sequence: 1, Digest: "d3", IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(MaxLifetime).Format(time.RFC3339Nano), Grants: map[string]string{"a": now.Add(MaxLifetime).Format(time.RFC3339Nano), "b": now.Add(MaxLifetime).Format(time.RFC3339Nano)}}
	if _, err := store.UpdateWithResult(first); err != nil {
		t.Fatal(err)
	}
	// A renewal with a higher sequence but an earlier issued_at still wins by
	// sequence; the same sequence with the same content is a no-op.
	renewal := clone(first)
	renewal.Sequence = 2
	renewal.IssuedAt = now.Add(-time.Second).Format(time.RFC3339Nano)
	renewal.ExpiresAt = now.Add(MaxLifetime - time.Second).Format(time.RFC3339Nano)
	renewal.Grants["a"] = renewal.ExpiresAt
	renewal.Grants["b"] = renewal.ExpiresAt
	if res, err := store.UpdateWithResult(renewal); err != nil || !res.Installed {
		t.Fatalf("higher sequence not installed: %+v err=%v", res, err)
	}
	if res, err := store.UpdateWithResult(first); err != nil || !res.Superseded {
		t.Fatalf("lower sequence replay was not superseded: %+v err=%v", res, err)
	}
	// Revision 4 revokes b explicitly and lists it in the deny watermark.
	revoke := &Lease{Revision: 4, Sequence: 1, Digest: "d4", IssuedAt: now.Add(time.Second).Format(time.RFC3339Nano), Grants: map[string]string{"a": now.Add(MaxLifetime).Format(time.RFC3339Nano)}, Denied: []string{"b"}}
	res, err := store.UpdateWithResult(revoke)
	if err != nil || len(res.Revoked) != 1 || res.Revoked[0] != "b" {
		t.Fatalf("revoke result: %+v err=%v", res, err)
	}
	if store.Allows("b", now.Add(2*time.Second)) || !store.Allows("a", now.Add(2*time.Second)) {
		t.Fatal("deny watermark or grant not honored")
	}
	if store.Status().Revision != 4 || store.Status().DeniedCount != 1 {
		t.Fatalf("status: %+v", store.Status())
	}
	// Restart: the watermark is persisted next to the lease.
	restarted := NewStore(path, nil)
	if !restarted.Denied("b") || restarted.Allows("b", now.Add(2*time.Second)) {
		t.Fatal("deny watermark lost across restart")
	}
	// A same-revision snapshot with a different digest is a conflict.
	conflict := clone(revoke)
	conflict.Digest = "other"
	conflict.Grants["c"] = now.Add(MaxLifetime).Format(time.RFC3339Nano)
	if _, err := restarted.UpdateWithResult(conflict); err == nil {
		t.Fatal("same revision with different digest accepted")
	}
	// A fresh lease issued after the installed one fully expired is accepted
	// even with a lower revision (Controller counters reset).
	reset := &Lease{Revision: 1, Sequence: 1, Digest: "r1", IssuedAt: now.Add(MaxLifetime + 2*time.Second).Format(time.RFC3339Nano), Grants: map[string]string{"a": now.Add(2*MaxLifetime + 2*time.Second).Format(time.RFC3339Nano)}}
	if res, err := restarted.UpdateWithResult(reset); err != nil || !res.Installed {
		t.Fatalf("post-expiry reset lease rejected: %+v err=%v", res, err)
	}
	// Denied b stays denied even if a later snapshot never mentions it.
	if restarted.Allows("b", now.Add(MaxLifetime+3*time.Second)) {
		t.Fatal("denied key re-admitted after counter reset")
	}
}

func TestAuthorizationPersistenceFailureDeniesExistingGrants(t *testing.T) {
	now := time.Now().UTC()
	store := NewStore("", nil)
	if err := store.Update(&Lease{Revision: 1, IssuedAt: now.Format(time.RFC3339Nano), Grants: map[string]string{"key": now.Add(time.Minute).Format(time.RFC3339Nano)}}); err != nil {
		t.Fatal(err)
	}
	store.path = t.TempDir()
	if err := store.Update(&Lease{Revision: 2, IssuedAt: now.Format(time.RFC3339Nano), Grants: map[string]string{}}); err == nil {
		t.Fatal("expected persistence failure")
	}
	if store.Allows("key", now) {
		t.Fatal("persistence failure retained old authorization")
	}
}

func TestNewerSnapshotGrantingDeniedKeyLiftsDenialAndOlderReplayCannot(t *testing.T) {
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "authorization.json")
	deadline := now.Add(MaxLifetime).Format(time.RFC3339Nano)
	store := NewStore(path, nil)
	granted := &Lease{Revision: 3, Sequence: 1, Digest: "d3", IssuedAt: now.Format(time.RFC3339Nano), Grants: map[string]string{"a": deadline, "k": deadline}}
	if err := store.Update(granted); err != nil {
		t.Fatal(err)
	}
	// A transient revision drops k and denies it.
	dropped := &Lease{Revision: 4, Sequence: 1, Digest: "d4", IssuedAt: now.Add(time.Second).Format(time.RFC3339Nano), Grants: map[string]string{"a": deadline}, Denied: []string{"k"}}
	if err := store.Update(dropped); err != nil {
		t.Fatal(err)
	}
	if store.Allows("k", now.Add(time.Second)) {
		t.Fatal("denial not honored")
	}
	// A renewal of the denying revision cannot re-admit k.
	renewal := &Lease{Revision: 4, Sequence: 2, Digest: "d4", IssuedAt: now.Add(2 * time.Second).Format(time.RFC3339Nano), Grants: map[string]string{"a": deadline}}
	if err := store.Update(renewal); err != nil {
		t.Fatal(err)
	}
	if !store.Denied("k") {
		t.Fatal("renewal of the denying revision lifted the denial")
	}
	// The next revision grants k again: the denial is lifted and persisted.
	regranted := &Lease{Revision: 5, Sequence: 1, Digest: "d5", IssuedAt: now.Add(3 * time.Second).Format(time.RFC3339Nano), Grants: map[string]string{"a": deadline, "k": deadline}}
	if err := store.Update(regranted); err != nil {
		t.Fatal(err)
	}
	if store.Denied("k") || !store.Allows("k", now.Add(3*time.Second)) {
		t.Fatal("newer grant did not lift the denial")
	}
	restarted := NewStore(path, nil)
	if restarted.Denied("k") || !restarted.Allows("k", now.Add(3*time.Second)) {
		t.Fatal("lifted denial reappeared after restart")
	}
	// Replaying the older grant set is superseded and changes nothing.
	if err := restarted.Update(granted); err != nil {
		t.Fatal(err)
	}
	if restarted.Status().Revision != 5 {
		t.Fatalf("older snapshot replaced newer: %+v", restarted.Status())
	}
	// An emergency denial at a revision the installed grant does not exceed
	// survives, and the same snapshot redelivered does not lift it.
	if err := restarted.Deny([]string{"k"}, 5); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Update(regranted); err != nil {
		t.Fatal(err)
	}
	if restarted.Allows("k", now.Add(4*time.Second)) {
		t.Fatal("same-revision snapshot lifted an emergency denial")
	}
}

func TestIdenticalSnapshotLiftsStaleDenialOfGrantedKey(t *testing.T) {
	now := time.Now().UTC()
	deadline := now.Add(MaxLifetime).Format(time.RFC3339Nano)
	store := NewStore(filepath.Join(t.TempDir(), "authorization.json"), nil)
	lease := &Lease{Revision: 7, Sequence: 1, Digest: "d7", IssuedAt: now.Format(time.RFC3339Nano), Grants: map[string]string{"k": deadline}}
	// A node that persisted a denial from an older revision while already
	// holding a newer lease that grants the key self-heals on redelivery.
	if err := store.Deny([]string{"k"}, 6); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(lease); err != nil {
		t.Fatal(err)
	}
	if err := store.Deny([]string{"k"}, 6); err != nil {
		t.Fatal(err)
	}
	if store.Allows("k", now) {
		t.Fatal("stale denial not recorded")
	}
	res, err := store.UpdateWithResult(clone(lease))
	if err != nil || res.Unchanged {
		t.Fatalf("identical snapshot did not lift stale denial: %+v err=%v", res, err)
	}
	if !store.Allows("k", now) {
		t.Fatal("stale denial still blocks a granted key")
	}
}

func TestAuthorizationStoreRecoversAfterTransientDiskWriteFailure(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "authorization.json")
	store := NewStore(goodPath, nil)
	rev1 := &Lease{
		Revision: 1,
		IssuedAt: now.Format(time.RFC3339Nano),
		Grants:   map[string]string{"a": now.Add(MaxLifetime).Format(time.RFC3339Nano)},
	}
	if err := store.Update(rev1); err != nil {
		t.Fatal(err)
	}
	if !store.Allows("a", now) {
		t.Fatal("expected rev1 to allow a")
	}

	// Simulate transient disk failure by pointing path beneath a regular file so MkdirAll fails for both files.
	blockedPath := filepath.Join(goodPath, "blocked", "authorization.json")
	store.path = blockedPath
	rev2 := &Lease{
		Revision: 2,
		IssuedAt: now.Add(time.Second).Format(time.RFC3339Nano),
		Grants:   map[string]string{"b": now.Add(MaxLifetime).Format(time.RFC3339Nano)},
		Denied:   []string{"a"},
	}
	if err := store.Update(rev2); err == nil {
		t.Fatal("expected disk write failure")
	}
	// While disk is broken, store must fail closed.
	if store.Allows("a", now) || store.Allows("b", now) {
		t.Fatal("store must fail closed while writeErr is active")
	}

	// Simulate disk recovery: subsequent valid Update must clear writeErr and serve.
	store.path = goodPath
	if err := store.Update(rev2); err != nil {
		t.Fatalf("expected recovery update to succeed, got %v", err)
	}
	if store.Allows("a", now.Add(time.Second)) {
		t.Fatal("denied key a must stay denied after recovery")
	}
	if !store.Allows("b", now.Add(time.Second)) {
		t.Fatal("store stayed permanently wedged after disk recovered")
	}

	// Also verify Deny transient failure -> recovery.
	store.path = blockedPath
	if err := store.Deny([]string{"b"}, 3); err == nil {
		t.Fatal("expected Deny write failure")
	}
	if store.Allows("b", now.Add(2*time.Second)) {
		t.Fatal("b must be denied in memory immediately")
	}
	store.path = goodPath
	if err := store.Deny([]string{"b"}, 3); err != nil {
		t.Fatalf("expected Deny retry after recovery to succeed, got %v", err)
	}
	if !store.Denied("b") || store.Allows("b", now.Add(2*time.Second)) {
		t.Fatal("b should stay denied after Deny recovery")
	}
}

func TestLeaseRejectsNonMonotonicOfflineGrantAndDenyCapacityError(t *testing.T) {
	now := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	lease := &Lease{
		Revision:                 1,
		IssuedAt:                 now.Format(time.RFC3339Nano),
		ExpiresAt:                now.Add(MaxLifetime).Format(time.RFC3339Nano),
		ContinueWhenDisconnected: true,
		Grants:                   map[string]string{"short": now.Add(time.Minute).Format(time.RFC3339Nano)},
		OfflineGrants:            map[string]string{"short": now.Add(10 * time.Minute).Format(time.RFC3339Nano)},
	}
	if err := lease.Validate(); err == nil {
		t.Fatal("expected non-monotonic offline grant extending past early grantEnd to fail Validate")
	}
	// Equal deadline (grantEnd == offlineEnd < expires) is valid and monotonic.
	lease.OfflineGrants["short"] = now.Add(time.Minute).Format(time.RFC3339Nano)
	if err := lease.Validate(); err != nil {
		t.Fatalf("expected matching early deadline to validate: %v", err)
	}
	if lease.Allows("short", now.Add(MaxLifetime)) {
		t.Fatal("expired early grant must not re-allow at lease expiry")
	}

	// Verify Deny returns ErrDenyCapacityExceeded when full with non-prunable entries.
	store := NewStore("", nil)
	store.SetClock(func() time.Time { return now })
	for i := 0; i < maxDeniedKeys; i++ {
		store.denied[fmt.Sprintf("k-%d", i)] = deniedEntry{Revision: 10, At: now.Format(time.RFC3339Nano)}
	}
	if err := store.Deny([]string{"overflow"}, 10); !errors.Is(err, ErrDenyCapacityExceeded) {
		t.Fatalf("expected ErrDenyCapacityExceeded, got %v", err)
	}
}
