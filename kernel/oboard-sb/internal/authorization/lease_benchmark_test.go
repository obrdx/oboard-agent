package authorization

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func BenchmarkStoreAllowsParallel(b *testing.B) {
	now := time.Now().UTC().Truncate(time.Second)
	store := NewStore(filepath.Join(b.TempDir(), "auth.json"), nil)
	if err := store.Update(&Lease{
		Revision:  1,
		Sequence:  1,
		Digest:    "d1",
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(MaxLifetime).Format(time.RFC3339Nano),
		Grants: map[string]string{
			"user-1": now.Add(MaxLifetime).Format(time.RFC3339Nano),
			"user-2": now.Add(MaxLifetime).Format(time.RFC3339Nano),
		},
	}); err != nil {
		b.Fatal(err)
	}
	checkAt := now.Add(time.Minute)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if !store.Allows("user-1", checkAt) {
				b.Fatal("expected user-1 allowed")
			}
		}
	})
}

func TestStoreSkipsEmptyDeniedRewriteAndMaintainsLockFreeConsistency(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.json")
	store := NewStore(path, nil)
	now := time.Now().UTC().Truncate(time.Second)
	if err := store.Update(&Lease{
		Revision:  1,
		Sequence:  1,
		Digest:    "d1",
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(MaxLifetime).Format(time.RFC3339Nano),
		Grants:    map[string]string{"u1": now.Add(MaxLifetime).Format(time.RFC3339Nano)},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".denied.json"); !os.IsNotExist(err) {
		t.Fatalf("expected empty denied file to be skipped, stat err=%v", err)
	}
	if !store.Allows("u1", now.Add(time.Second)) {
		t.Fatal("expected u1 allowed")
	}
	if err := store.Deny([]string{"u1"}, 1); err != nil {
		t.Fatal(err)
	}
	if store.Allows("u1", now.Add(time.Second)) {
		t.Fatal("expected denied u1 rejected immediately")
	}
	if _, err := os.Stat(path + ".denied.json"); err != nil {
		t.Fatalf("expected non-empty denied file on disk, err=%v", err)
	}
}
