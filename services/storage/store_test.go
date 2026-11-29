package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/JamesOlaitan/epidermis/services/audit"
	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func testSnapshot() registry.Snapshot {
	return registry.Snapshot{Revision: 1, ValidUntil: 500, Issuers: []protocol.Issuer{}, Revoked: []string{}}
}

func testSession() Session {
	return Session{ID: strings.Repeat("a", 64), Action: protocol.Action{Kind: "bank.transfer", Fields: []protocol.Field{{"destination", "private-account"}}},
		Challenge: protocol.Challenge{IssuedAt: 100, ExpiresAt: 300, ActionDigest: strings.Repeat("b", 64)},
		Policy:    policy.Definition{ID: "transfer"}}
}

func testVerification() protocol.Verification {
	return protocol.Verification{ActionDigest: testSession().Challenge.ActionDigest, ApproverFingerprints: []string{strings.Repeat("c", 64)}, ValidUntil: 300}
}

func errorCode(err error) string {
	var decision *protocol.Error
	if errors.As(err, &decision) {
		return decision.Code
	}
	return ""
}

func TestCommitConsumesOnceUnderConcurrentRequests(t *testing.T) {
	store := NewMemory(testSnapshot(), func() uint64 { return 200 })
	session := testSession()
	if err := store.SaveChallenge(session, 100); err != nil {
		t.Fatal(err)
	}
	var successes atomic.Int32
	var wait sync.WaitGroup
	for i := 0; i < 16; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := store.CommitVerification(session.ID, 1, testVerification()); err == nil {
				successes.Add(1)
			} else if errorCode(err) != "replay" {
				t.Error(err)
			}
		}()
	}
	wait.Wait()
	if successes.Load() != 1 {
		t.Fatalf("successful authorizations=%d", successes.Load())
	}
	if got := len(store.AuditEvents(100)); got != 2 {
		t.Fatalf("audit count=%d", got)
	}
	if err := store.SaveChallenge(session, 200); errorCode(err) != "challenge_exists" {
		t.Fatalf("consumed request overwritten: %v", err)
	}
}

func TestCommitRejectsChangedAuthorityAndExpiry(t *testing.T) {
	for _, test := range []struct {
		name, code string
		now        uint64
		change     func(*Store, *protocol.Verification)
	}{
		{"before_issue", "challenge_expired", 99, nil},
		{"at_challenge_expiry", "challenge_expired", 300, nil},
		{"at_credential_expiry", "credential_expired", 200, func(_ *Store, v *protocol.Verification) { v.ValidUntil = 200 }},
		{"stale_registry", "trust_unavailable", 200, func(s *Store, _ *protocol.Verification) { s.data.Registry.ValidUntil = 200 }},
		{"revoked_during_verification", "trust_changed", 200, func(s *Store, _ *protocol.Verification) {
			if err := s.RevokeCredential(strings.Repeat("d", 64), 199); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong_digest", "core_unavailable", 200, func(_ *Store, v *protocol.Verification) { v.ActionDigest = "wrong" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := NewMemory(testSnapshot(), func() uint64 { return test.now })
			if err := store.SaveChallenge(testSession(), 100); err != nil {
				t.Fatal(err)
			}
			verification := testVerification()
			if test.change != nil {
				test.change(store, &verification)
			}
			_, err := store.CommitVerification(testSession().ID, 1, verification)
			if errorCode(err) != test.code {
				t.Fatalf("got %v, want %s", err, test.code)
			}
			if store.data.Sessions[testSession().ID].Consumed {
				t.Fatal("failed authorization consumed challenge")
			}
		})
	}
}

func TestFileStorePreservesConsumptionAndRevocationAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := OpenFile(path, testSnapshot(), func() uint64 { return 200 })
	if err != nil {
		t.Fatal(err)
	}
	if second, err := OpenFile(path, testSnapshot(), func() uint64 { return 200 }); err == nil {
		second.Close()
		t.Fatal("second process lock acquired")
	}
	if err := store.SaveChallenge(testSession(), 100); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("d", 64)
	if err := store.RevokeCredential(id, 190); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitVerification(testSession().ID, 2, testVerification()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenFile(path, testSnapshot(), func() uint64 { return 200 })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.LoadChallenge(testSession().ID, 201); errorCode(err) != "replay" {
		t.Fatal(err)
	}
	snapshot, err := store.TrustSnapshot(201)
	if err != nil || len(snapshot.Revoked) != 1 || snapshot.Revoked[0] != id {
		t.Fatalf("lost revocation: %+v, %v", snapshot, err)
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bytes), "private-account") {
		t.Fatal("completed action retained")
	}
}

func TestPersistenceFailureDeniesAuthorization(t *testing.T) {
	store := NewMemory(testSnapshot(), func() uint64 { return 200 })
	if err := store.SaveChallenge(testSession(), 100); err != nil {
		t.Fatal(err)
	}
	store.path = filepath.Join(t.TempDir(), "missing", "state.json")
	if _, err := store.CommitVerification(testSession().ID, 1, testVerification()); errorCode(err) != "storage_unavailable" {
		t.Fatal(err)
	}
	if store.data.Sessions[testSession().ID].Consumed {
		t.Fatal("failed write published authorization")
	}
	if _, err := store.TrustSnapshot(200); errorCode(err) != "storage_unavailable" {
		t.Fatal("failed store stayed usable")
	}
}

func TestRegistryReplacementCannotUndoRevocation(t *testing.T) {
	store := NewMemory(testSnapshot(), func() uint64 { return 200 })
	id := strings.Repeat("d", 64)
	if err := store.RevokeCredential(id, 100); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceRegistry(testSnapshot(), 101); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.TrustSnapshot(102)
	if err != nil || len(snapshot.Revoked) != 1 {
		t.Fatal("registry update undid revocation")
	}
}

func TestSessionCapacityBoundary(t *testing.T) {
	store := NewMemory(testSnapshot(), func() uint64 { return 200 })
	for i := 0; i < maxSessions-1; i++ {
		session := testSession()
		session.ID = fmt.Sprintf("%064x", i)
		store.data.Sessions[session.ID] = session
	}
	if err := store.SaveChallenge(testSession(), 100); err != nil {
		t.Fatal(err)
	}
	session := testSession()
	session.ID = strings.Repeat("e", 64)
	if err := store.SaveChallenge(session, 100); errorCode(err) != "storage_full" {
		t.Fatalf("capacity accepted: %v", err)
	}
}

func TestFullAuditPreventsChallengeConsumption(t *testing.T) {
	store := NewMemory(testSnapshot(), func() uint64 { return 200 })
	if err := store.SaveChallenge(testSession(), 100); err != nil {
		t.Fatal(err)
	}
	store.data.Audit = make([]audit.Event, maxAuditEvents)
	if _, err := store.CommitVerification(testSession().ID, 1, testVerification()); errorCode(err) != "storage_full" {
		t.Fatal(err)
	}
	if store.data.Sessions[testSession().ID].Consumed {
		t.Fatal("unaudited authorization published")
	}
}

func TestCommitSamplesTimeUnderLockAtEachExpirationBoundary(t *testing.T) {
	for _, test := range []struct{ name, code string }{
		{"challenge", "challenge_expired"},
		{"credential", "credential_expired"},
		{"registry", "trust_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var current atomic.Uint64
			current.Store(299)
			var sampledOutsideLock atomic.Bool
			var store *Store
			clock := func() uint64 {
				if store.mu.TryLock() {
					store.mu.Unlock()
					sampledOutsideLock.Store(true)
				}
				return current.Load()
			}
			snapshot, session, result := testSnapshot(), testSession(), testVerification()
			session.Challenge.ExpiresAt, result.ValidUntil = 500, 500
			switch test.name {
			case "challenge":
				session.Challenge.ExpiresAt = 300
			case "credential":
				result.ValidUntil = 300
			case "registry":
				snapshot.ValidUntil = 300
			}
			store = NewMemory(snapshot, clock)
			if err := store.SaveChallenge(session, 100); err != nil {
				t.Fatal(err)
			}
			store.mu.Lock()
			started, finished := make(chan struct{}), make(chan error, 1)
			go func() {
				close(started)
				_, err := store.CommitVerification(session.ID, snapshot.Revision, result)
				finished <- err
			}()
			<-started
			current.Store(300)
			store.mu.Unlock()
			if err := <-finished; errorCode(err) != test.code {
				t.Fatalf("got %v, want %s", err, test.code)
			}
			if sampledOutsideLock.Load() {
				t.Fatal("commit sampled time outside the transaction lock")
			}
			if store.data.Sessions[session.ID].Consumed {
				t.Fatal("expired authorization consumed challenge")
			}
			if len(store.AuditEvents(100)) != 1 {
				t.Fatal("expired authorization appended a success event")
			}
		})
	}
}

func TestCommitAcceptsTheInstantBeforeExpiration(t *testing.T) {
	var store *Store
	clock := func() uint64 {
		if store.mu.TryLock() {
			store.mu.Unlock()
			t.Error("commit sampled time outside the transaction lock")
		}
		return 299
	}
	store = NewMemory(testSnapshot(), clock)
	if err := store.SaveChallenge(testSession(), 100); err != nil {
		t.Fatal(err)
	}
	receipt, err := store.CommitVerification(testSession().ID, 1, testVerification())
	if err != nil || receipt.VerifiedAt != 299 {
		t.Fatalf("receipt=%+v, error=%v", receipt, err)
	}
}

func TestRestartIgnoresExpiredBootstrapWhenPersistedTrustIsFresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	current := uint64(100)
	clock := func() uint64 { return current }
	bootstrap := testSnapshot()
	bootstrap.ValidUntil = 200
	store, err := OpenFile(path, bootstrap, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceRegistry(testSnapshot(), 100); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	current = 300
	store, err = OpenFile(path, bootstrap, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	snapshot, err := store.TrustSnapshot(current)
	if err != nil || snapshot.ValidUntil != 500 {
		t.Fatalf("snapshot=%+v, error=%v", snapshot, err)
	}
	newPath := filepath.Join(t.TempDir(), "new-state.json")
	if unexpected, err := OpenFile(newPath, bootstrap, clock); errorCode(err) != "trust_unavailable" {
		if unexpected != nil {
			unexpected.Close()
		}
		t.Fatalf("expired bootstrap initialized new state: %v", err)
	}
	if _, err := os.Stat(newPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed initialization created state: %v", err)
	}
}

func revocationIDs(first, count int) []string {
	ids := make([]string, count)
	for index := range ids {
		ids[index] = fmt.Sprintf("%064x", first+index)
	}
	return ids
}

func TestRegistryRejectsOversizedMergedRevocationsWithoutPersisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clock := func() uint64 { return 200 }
	store, err := OpenFile(path, testSnapshot(), clock)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	first, second := testSnapshot(), testSnapshot()
	first.Revoked, second.Revoked = revocationIDs(0, 8000), revocationIDs(8000, 8000)
	if err := store.ReplaceRegistry(first, 200); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceRegistry(second, 200); errorCode(err) != "registry_too_large" {
		t.Fatalf("oversized merge accepted: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("rejected registry changed persisted state")
	}
	snapshot, err := store.TrustSnapshot(200)
	if err != nil || len(snapshot.Revoked) != 8000 {
		t.Fatalf("revocations=%d, error=%v", len(snapshot.Revoked), err)
	}
}

func TestIndividualRevocationUsesTheSameRegistryBudget(t *testing.T) {
	snapshot := testSnapshot()
	empty, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	// Each canonical ID adds 66 quoted bytes plus a comma, except the first comma.
	count := (protocol.MaxJSONBytes - len(empty) + 1) / 67
	snapshot.Revoked = revocationIDs(0, count)
	if err := snapshot.ValidateStructure(); err != nil {
		t.Fatal(err)
	}
	store := NewMemory(snapshot, func() uint64 { return 200 })
	if err := store.RevokeCredential(fmt.Sprintf("%064x", count), 200); errorCode(err) != "registry_too_large" {
		t.Fatalf("oversized revocation accepted: %v", err)
	}
	result, err := store.TrustSnapshot(200)
	if err != nil || len(result.Revoked) != count || result.Revision != snapshot.Revision {
		t.Fatal("rejected revocation changed registry")
	}
}
