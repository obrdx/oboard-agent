package minibox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	protocol "github.com/OboardProject/oboard-agent/kernel/oboard-sb/OProto"
	box "github.com/sagernet/sing-box"
)

func TestRuntimeUsersRestoreAfterTopologyChange(t *testing.T) {
	for _, tc := range []struct {
		name        string
		scope       []string
		convert     bool
		removeRoute bool
	}{
		{"remove inbound", []string{"in-1"}, false, false},
		{"remove all", nil, false, false},
		{"change protocol", []string{"in-1", "in-56"}, true, false},
		{"remove route", []string{"in-1", "in-56"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := tc.scope
			path := filepath.Join(t.TempDir(), "kernel-users.json")
			converted := false
			routeRemoved := false
			start := func(scope []string) *RuntimeUsers {
				t.Helper()
				inbounds := []map[string]any{}
				for _, tag := range scope {
					in := map[string]any{"tag": tag, "listen": "127.0.0.1", "listen_port": 0, "users": []any{}}
					if tag == "in-1" || converted {
						in["type"], in["version"], in["auth_mode"] = "snell", 6, "multi_psk"
					} else {
						in["type"], in["method"] = "shadowsocks", "aes-128-gcm"
					}
					inbounds = append(inbounds, in)
				}
				outbounds := []map[string]any{{"type": "direct", "tag": "direct"}}
				if !routeRemoved {
					outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "old-route"})
				}
				raw, err := json.Marshal(map[string]any{"inbounds": inbounds, "outbounds": outbounds, "_oboard": map[string]any{"runtime_users": map[string]any{"inbounds": scope}}})
				if err != nil {
					t.Fatal(err)
				}
				configPath := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(configPath, raw, 0600); err != nil {
					t.Fatal(err)
				}
				opts, metadata, err := LoadConfig(configPath, nil, HY2Tuning{})
				if err != nil {
					t.Fatal(err)
				}
				ctx := Context(context.Background())
				b, err := box.New(box.Options{Context: ctx, Options: opts})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = b.Close() })
				tracker := AttachRuntimeTrackers(ctx, metadata)
				if err := b.Start(); err != nil {
					t.Fatal(err)
				}
				return NewRuntimeUsers(path, nil, b, tracker, scope)
			}
			oldScope := []string{"in-1", "in-56"}
			old := start(oldScope)
			ss := testUserEntry("in-56", "bob", "ss-key")
			ss.Credential = UserCredential{Password: "test-password"}
			ss.RouteOutbound = "old-route"
			entries := []UserInstallEntry{snellTestEntry("alice", "snell-key", "test-snell-psk-123456", 1), ss}
			digest, err := UsersDigest(10, oldScope, entries)
			if err != nil {
				t.Fatal(err)
			}
			req := UserInstallRequest{Scope: oldScope, UsersRevision: 10, UsersDigest: digest, Mode: "full", Entries: entries}
			if _, err := old.Install(req); err != nil {
				t.Fatal(err)
			}
			refreshed := append([]UserInstallEntry(nil), entries...)
			refreshed[0].Policy.UsedBaselineBytes = 1024
			refreshed[0].Policy.LeaseBytes = 2048
			refreshed[0].Policy.ResetLeaseBytes = 4096
			refreshedDigest, err := UsersDigest(10, oldScope, refreshed)
			if err != nil {
				t.Fatal(err)
			}
			refresh := UserInstallRequest{Scope: oldScope, UsersRevision: 10, UsersDigest: refreshedDigest, Mode: "full", Entries: refreshed}
			if status, err := old.Install(refresh); err != nil || status.UsersDigest != refreshedDigest {
				t.Fatalf("same-revision lease refresh failed: status=%+v err=%v", status, err)
			}
			conflict := append([]UserInstallEntry(nil), refreshed...)
			conflict[0].Credential.PSK = "different-snell-psk-123456"
			conflictDigest, err := UsersDigest(10, oldScope, conflict)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := old.Install(UserInstallRequest{Scope: oldScope, UsersRevision: 10, UsersDigest: conflictDigest, Mode: "full", Entries: conflict}); !errors.Is(err, ErrUserInstallDigest) {
				t.Fatalf("same-revision credential conflict accepted: %v", err)
			}
			if old.Status().UsersDigest != refreshedDigest {
				t.Fatal("credential conflict changed installed snapshot")
			}
			entries, digest = refreshed, refreshedDigest
			req = refresh
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			converted = tc.convert
			routeRemoved = tc.removeRoute
			restarted := start(scope)
			if err := restarted.Restore(); err != nil {
				t.Fatalf("restart after removing Shadowsocks: %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("restore changed durable snapshot")
			}
			if restarted.current.Revision != 10 || restarted.current.Digest != digest {
				t.Fatal("restore lost revision protection")
			}
			if restarted.tracker.stateForKey("user:bob") != nil {
				t.Fatal("removed inbound user was restored")
			}
			if len(scope) > 0 && restarted.tracker.stateForKey("user:alice") == nil {
				t.Fatal("Snell user was not restored")
			}
			wantReplayError := ErrUserInstallMissingInbound
			if tc.removeRoute {
				wantReplayError = ErrUserInstallMissingOutbound
			} else if len(scope) == 2 {
				wantReplayError = ErrUserInstallIllegal
			}
			if _, err := restarted.Install(req); !errors.Is(err, wantReplayError) {
				t.Fatalf("live replay accepted removed scope: %v", err)
			}
			stale := req
			stale.UsersRevision = 9
			stale.UsersDigest, _ = UsersDigest(9, oldScope, entries)
			if _, err := restarted.Install(stale); !errors.Is(err, ErrUserInstallBase) {
				t.Fatalf("older snapshot accepted: %v", err)
			}
			converted = false
			routeRemoved = false
			rollback := start(oldScope)
			if err := rollback.Restore(); err != nil {
				t.Fatalf("rollback: %v", err)
			}
			if rollback.tracker.stateForKey("user:bob") == nil {
				t.Fatal("rollback lost old inbound user")
			}
			if len(scope) > 0 {
				installSnellTest(t, restarted, 11, entries[:1])
				if restarted.Status().UsersRevision != 11 {
					t.Fatal("new full snapshot did not converge")
				}
			}
			var corrupt persistedUsers
			if err := json.Unmarshal(before, &corrupt); err != nil {
				t.Fatal(err)
			}
			corrupt.Current.Digest = "invalid"
			raw, err := json.Marshal(corrupt)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := start(scope).Restore(); !errors.Is(err, ErrUserInstallDigest) {
				t.Fatalf("removed scope bypassed integrity check: %v", err)
			}
		})
	}
}

func testUserEntry(tag, user, key string) UserInstallEntry {
	return UserInstallEntry{
		InboundTag:       tag,
		AuthUser:         user,
		AuthorizationKey: key,
		Credential:       UserCredential{UUID: "11111111-1111-1111-1111-111111111111"},
		Identity:         UserIdentity{UserID: 7, InboundID: 1, CredentialStatus: "active"},
		RouteOutbound:    "direct",
		Policy:           RuntimeUserLimit{Billable: true, UserID: 7},
	}
}

func TestUsersDigestIsStableAcrossEntryOrder(t *testing.T) {
	first, err := UsersDigest(3, []string{"in-b", "in-a"}, []UserInstallEntry{
		testUserEntry("in-b", "bob", "k-b"),
		testUserEntry("in-a", "alice", "k-a"),
	})
	if err != nil || first == "" {
		t.Fatalf("digest=%q err=%v", first, err)
	}
	second, err := UsersDigest(3, []string{"in-a", "in-b"}, []UserInstallEntry{
		testUserEntry("in-a", "alice", "k-a"),
		testUserEntry("in-b", "bob", "k-b"),
	})
	if err != nil || second != first {
		t.Fatalf("order changed digest: %q vs %q err=%v", first, second, err)
	}
	other, err := UsersDigest(4, []string{"in-a", "in-b"}, []UserInstallEntry{
		testUserEntry("in-a", "alice", "k-a"),
		testUserEntry("in-b", "bob", "k-b"),
	})
	if err != nil || other == first {
		t.Fatal("revision is not part of the digest")
	}
}

func TestRuntimeUsersFullInstallRejectsBadDigestAndPersistsCommit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kernel-users.json")
	users := NewRuntimeUsers(path, nil, nil, nil, []string{"in-a"})
	entry := testUserEntry("in-a", "alice", "k-a")
	digest, err := UsersDigest(1, []string{"in-a"}, []UserInstallEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	_, err = users.Install(UserInstallRequest{Scope: []string{"in-a"}, UsersRevision: 1, UsersDigest: "deadbeef", Mode: "full", Entries: []UserInstallEntry{entry}})
	if !errors.Is(err, ErrUserInstallDigest) {
		t.Fatalf("wanted digest error, got %v", err)
	}
	// A missing runtime is rejected before writing a recoverable candidate.
	_, err = users.Install(UserInstallRequest{Scope: []string{"in-a"}, UsersRevision: 1, UsersDigest: digest, Mode: "full", Entries: []UserInstallEntry{entry}})
	if !errors.Is(err, ErrUserInstallCapability) {
		t.Fatalf("expected capability rejection, got %v", err)
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid candidate persisted: %v", err)
	}

}

func TestRuntimeUsersDeltaDeleteDoesNotRequireAuthorizationKey(t *testing.T) {
	users := NewRuntimeUsers("", nil, nil, nil, []string{"in-a"})
	entry := testUserEntry("in-a", "alice", "k-a")
	digest, err := UsersDigest(1, []string{"in-a"}, []UserInstallEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	users.current = &UserSnapshot{Revision: 1, Digest: digest, Scope: []string{"in-a"}, Entries: []UserInstallEntry{entry}}
	deleted := UserInstallEntry{InboundTag: "in-a", AuthUser: "alice"}
	next, err := UsersDigest(2, []string{"in-a"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := users.buildSnapshot(UserInstallRequest{Scope: []string{"in-a"}, UsersRevision: 2, UsersDigest: next, Mode: "delta", BaseRevision: 1, Entries: []UserInstallEntry{deleted}}, []UserInstallEntry{deleted})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Revision != 2 || len(snapshot.Entries) != 0 || snapshot.Digest != next {
		t.Fatalf("delete snapshot: %+v", snapshot)
	}
}

func TestRuntimeUsersIllegalInstallRejected(t *testing.T) {
	users := NewRuntimeUsers("", nil, nil, nil, []string{"in-a"})
	if _, err := users.Install(UserInstallRequest{}); !errors.Is(err, ErrUserInstallIllegal) {
		t.Fatalf("empty request: %v", err)
	}
	if _, err := users.Install(UserInstallRequest{Scope: []string{"in-a"}, UsersRevision: 1, UsersDigest: "x", Mode: "replace"}); !errors.Is(err, ErrUserInstallIllegal) {
		t.Fatalf("bad mode: %v", err)
	}
	if _, err := users.buildSnapshot(UserInstallRequest{Scope: []string{"in-a"}, UsersRevision: 1, UsersDigest: "x", Mode: "full"}, []UserInstallEntry{{InboundTag: "in-a", AuthUser: "alice"}}); !errors.Is(err, ErrUserInstallIllegal) {
		t.Fatalf("full delete marker: %v", err)
	}
	if _, err := users.buildSnapshot(UserInstallRequest{Scope: []string{"in-a"}, UsersRevision: 1, UsersDigest: "x", Mode: "full"}, []UserInstallEntry{{InboundTag: "other", AuthUser: "alice", AuthorizationKey: "k", Credential: UserCredential{UUID: "u"}}}); !errors.Is(err, ErrUserInstallIllegal) {
		t.Fatalf("out of scope: %v", err)
	}
}

func TestNormalizeOperationalConfigStripsRuntimeUsers(t *testing.T) {
	raw := []byte(`{
		"inbounds": [{"tag":"in-a","type":"vless","users":[{"name":"alice","uuid":"11111111-1111-1111-1111-111111111111"}]}],
		"outbounds": [{"tag":"direct","type":"direct"},{"tag":"userselector-in-a","type":"user-selector","users":{"alice":"direct"}}],
		"_oboard": {
			"runtime_users": {"inbounds":["in-a"]},
			"rate_limits": {"users":{"alice":{"user_id":7,"authorization_key":"k-alice","billable":true},"other":{"user_id":8,"authorization_key":"k-other","billable":true}}},
			"authorization": {"revision":1,"issued_at":"2026-09-07T00:00:00Z","grants":{"k-alice":"2026-09-07T00:05:00Z"}}
		}
	}`)
	normalized, err := NormalizeOperationalConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(normalized, &object); err != nil {
		t.Fatal(err)
	}
	inbound := object["inbounds"].([]any)[0].(map[string]any)
	if _, ok := inbound["users"]; ok {
		t.Fatalf("inbound users were not stripped: %s", normalized)
	}
	foundSelector := false
	for _, rawOutbound := range object["outbounds"].([]any) {
		outbound := rawOutbound.(map[string]any)
		if outbound["tag"] == "userselector-in-a" {
			foundSelector = true
			if _, ok := outbound["users"]; ok {
				t.Fatalf("user-selector users were not stripped: %s", normalized)
			}
		}
	}
	if !foundSelector {
		t.Fatal("user-selector outbound missing after normalize")
	}
	metadata := object["_oboard"].(map[string]any)
	if _, ok := metadata["authorization"]; ok {
		t.Fatal("authorization metadata should stay outside the operational digest")
	}
	limits := metadata["rate_limits"].(map[string]any)
	users := limits["users"].(map[string]any)
	if _, ok := users["alice"]; ok {
		t.Fatal("runtime user rate-limit entry was not stripped")
	}
	if _, ok := users["other"]; !ok {
		t.Fatal("unrelated rate-limit user was stripped")
	}
}

func TestReplaceScopedUsersKeepsRemovedUserCounters(t *testing.T) {
	tracker := NewRateLimitTracker(RuntimeMetadata{})
	entry := UserInstallEntry{
		AuthUser: "alice",
		Identity: UserIdentity{UserID: 7, InboundID: 1},
		Policy:   RuntimeUserLimit{Billable: true, UserID: 7, InboundID: 1},
	}
	tracker.ReplaceScopedUsers([]string{"in-a"}, []UserInstallEntry{entry})
	state := tracker.stateForKey("user:alice")
	if state == nil {
		t.Fatal("installed user has no tracker state")
	}
	state.addTraffic(128, 256)
	tracker.ReplaceScopedUsers([]string{"in-a"}, nil)
	kept := tracker.stateForKey("user:alice")
	if kept == nil {
		t.Fatal("removed user counters were dropped")
	}
	counter, ok := kept.snapshot()
	if !ok || counter.Upload != 128 || counter.Download != 256 {
		t.Fatalf("tail traffic lost: ok=%v %+v", ok, counter)
	}
}

func TestRuntimeUsersChunkRecoveryRetainsPreparedParts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	users := NewRuntimeUsers(path, nil, nil, nil, []string{"in-a"})
	entry := testUserEntry("in-a", "alice", "key-a")
	entries := []UserInstallEntry{entry}
	payload, _ := json.Marshal(entries)
	sum := sha256.Sum256(payload)
	req := UserInstallRequest{Scope: []string{"in-a"}, UsersRevision: 1, UsersDigest: "pending-digest", Mode: "full", Entries: entries, Chunk: &UserInstallChunk{Index: 0, Total: 2, SHA256: hex.EncodeToString(sum[:])}}
	if _, err := users.Install(req); !errors.Is(err, ErrUserInstallIncomplete) {
		t.Fatal(err)
	}
	restored := NewRuntimeUsers(path, nil, nil, nil, []string{"in-a"})
	if err := restored.Restore(); err != nil {
		t.Fatal(err)
	}
	if restored.current != nil || restored.chunks == nil || len(restored.chunks.Parts[0]) == 0 {
		t.Fatal("prepared part was lost or activated")
	}
	req.Mode = "delta"
	if _, _, err := restored.acceptChunk(req); !errors.Is(err, ErrUserInstallIllegal) {
		t.Fatal("mixed chunk mode accepted")
	}
	req.Mode = "full"
	if _, err := restored.buildSnapshot(req, []UserInstallEntry{entry, entry}); !errors.Is(err, ErrUserInstallIllegal) {
		t.Fatal("duplicate entry accepted")
	}
}

func TestRuntimeUsersOProtoInstallValidateAndRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kernel-users.json")
	credA := protocol.EncodePSKCredential(protocol.PSKCredential{
		Handle: [8]byte{1, 2, 3}, Key: [16]byte{4, 5, 6}, ClientID: [16]byte{7}, ServerID: [16]byte{8}, Route: 1, Grant: 2,
	})
	start := func() *RuntimeUsers {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		raw, err := json.Marshal(map[string]any{
			"inbounds": []map[string]any{{
				"type":          "oproto",
				"tag":           "in-oproto",
				"transport":     "tcp",
				"listen":        "127.0.0.1",
				"listen_port":   port,
				"managed_users": true,
				"tcp_peers":     []any{},
			}},
			"outbounds": []map[string]any{
				{"type": "direct", "tag": "direct"},
				{"type": "user-selector", "tag": "userselector-in-oproto", "users": map[string]string{}},
			},
			"_oboard": map[string]any{"runtime_users": map[string]any{"inbounds": []string{"in-oproto"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		opts, metadata, err := LoadConfig(cfgPath, nil, HY2Tuning{})
		if err != nil {
			t.Fatal(err)
		}
		ctx := Context(context.Background())
		b, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		tracker := AttachRuntimeTrackers(ctx, metadata)
		if err := b.Start(); err != nil {
			t.Fatal(err)
		}
		return NewRuntimeUsers(path, nil, b, tracker, []string{"in-oproto"})
	}

	ru := start()
	bad := testUserEntry("in-oproto", "alice", "key-a")
	bad.Credential = UserCredential{Password: "not-a-valid-oproto-cred"}
	badDigest, _ := UsersDigest(1, []string{"in-oproto"}, []UserInstallEntry{bad})
	if _, err := ru.Install(UserInstallRequest{Scope: []string{"in-oproto"}, UsersRevision: 1, UsersDigest: badDigest, Mode: "full", Entries: []UserInstallEntry{bad}}); err == nil {
		t.Fatal("expected malformed OProto credential to be rejected")
	}

	good := testUserEntry("in-oproto", "alice", "key-a")
	good.Credential = UserCredential{Password: credA}
	goodDigest, err := UsersDigest(2, []string{"in-oproto"}, []UserInstallEntry{good})
	if err != nil {
		t.Fatal(err)
	}
	status, err := ru.Install(UserInstallRequest{Scope: []string{"in-oproto"}, UsersRevision: 2, UsersDigest: goodDigest, Mode: "full", Entries: []UserInstallEntry{good}})
	if err != nil || status.PerInbound["in-oproto"] != "oproto" {
		t.Fatalf("install OProto runtime user: status=%+v err=%v", status, err)
	}

	restarted := start()
	if err := restarted.Restore(); err != nil {
		t.Fatalf("restore OProto runtime user: %v", err)
	}
	if restarted.Status().UsersRevision != 2 || restarted.Status().UsersDigest != goodDigest {
		t.Fatalf("restored status mismatch: %+v", restarted.Status())
	}
}

func TestNormalizeOperationalConfigPreservesStaticRateLimitsWhenRuntimeInboundEmpty(t *testing.T) {
	raw := []byte(`{
		"inbounds": [
			{"tag":"in-vless","type":"vless","users":[]},
			{"tag":"in-static","type":"anytls","users":[{"name":"bob","password":"secret"}]}
		],
		"outbounds": [{"tag":"direct","type":"direct"},{"tag":"userselector-in-vless","type":"user-selector"}],
		"_oboard": {
			"runtime_users": {"inbounds":["in-vless"]},
			"rate_limits": {"users":{"bob":{"user_id":8,"authorization_key":"k-bob","billable":true}}}
		}
	}`)
	normalized, err := NormalizeOperationalConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(normalized, &object); err != nil {
		t.Fatal(err)
	}
	metadata := object["_oboard"].(map[string]any)
	limits := metadata["rate_limits"].(map[string]any)
	users := limits["users"].(map[string]any)
	if _, ok := users["bob"]; !ok {
		t.Fatalf("static inbound user rate_limits entry was dropped when runtime inbound had zero inline users: %s", normalized)
	}
}

func TestRuntimeUsersPreValidatesVLESSHysteria2AndShadowsocks2022(t *testing.T) {
	raw, err := json.Marshal(map[string]any{
		"inbounds": []map[string]any{
			{"tag": "in-vless", "type": "vless", "listen": "127.0.0.1", "listen_port": 0, "users": []any{}},
			{"tag": "in-ss", "type": "shadowsocks", "listen": "127.0.0.1", "listen_port": 0, "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==", "managed": true},
		},
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
		"_oboard":   map[string]any{"runtime_users": map[string]any{"inbounds": []string{"in-vless", "in-ss"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	opts, metadata, err := LoadConfig(cfgPath, nil, HY2Tuning{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := Context(context.Background())
	b, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	tracker := AttachRuntimeTrackers(ctx, metadata)
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	ru := NewRuntimeUsers(filepath.Join(t.TempDir(), "kernel-users.json"), nil, b, tracker, []string{"in-vless", "in-ss"})

	// VLESS entry with Password instead of UUID must fail pre-validation before any inbound mutates.
	badVLESS := testUserEntry("in-vless", "alice", "k-a")
	badVLESS.Credential = UserCredential{Password: "wrong-field"}
	d1, _ := UsersDigest(1, []string{"in-vless", "in-ss"}, []UserInstallEntry{badVLESS})
	if _, err := ru.Install(UserInstallRequest{Scope: []string{"in-vless", "in-ss"}, UsersRevision: 1, UsersDigest: d1, Mode: "full", Entries: []UserInstallEntry{badVLESS}}); !errors.Is(err, ErrUserInstallIllegal) {
		t.Fatalf("expected ErrUserInstallIllegal for bad VLESS credential, got %v", err)
	}

	// Shadowsocks 2022 entry with invalid base64 password alongside valid VLESS must fail pre-validation before VLESS mutates.
	goodVLESS := testUserEntry("in-vless", "alice", "k-a")
	badSS := testUserEntry("in-ss", "bob", "k-b")
	badSS.Credential = UserCredential{Password: "not-valid-base64!!!"}
	d2, _ := UsersDigest(2, []string{"in-vless", "in-ss"}, []UserInstallEntry{goodVLESS, badSS})
	if _, err := ru.Install(UserInstallRequest{Scope: []string{"in-vless", "in-ss"}, UsersRevision: 2, UsersDigest: d2, Mode: "full", Entries: []UserInstallEntry{goodVLESS, badSS}}); !errors.Is(err, ErrUserInstallIllegal) {
		t.Fatalf("expected ErrUserInstallIllegal for bad SS 2022 password, got %v", err)
	}
	if tracker.stateForKey("user:alice") != nil {
		t.Fatal("failed install mutated tracker for valid sibling inbound")
	}
}
