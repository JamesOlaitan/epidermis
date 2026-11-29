package storage

import (
	"encoding/json"
	"errors"
	"github.com/JamesOlaitan/epidermis/services/audit"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"os"
	"slices"
	"sync"
)

const maxSessions = 2048
const maxAuditEvents = 10000

type state struct {
	Version  int                `json:"version"`
	Registry registry.Snapshot  `json:"registry"`
	Sessions map[string]Session `json:"sessions"`
	Audit    []audit.Event      `json:"audit"`
}

type Store struct {
	mu     sync.Mutex
	data   state
	path   string
	lock   *os.File
	failed bool
	now    func() uint64
}

// NewMemory creates isolated state with an injected clock for commit validation.
func NewMemory(snapshot registry.Snapshot, now func() uint64) *Store {
	return &Store{
		data: state{
			Version:  1,
			Registry: copyValue(snapshot),
			Sessions: make(map[string]Session),
			Audit:    []audit.Event{},
		},
		now: now,
	}
}

// SaveChallenge persists an issued authorization request.
func (s *Store) SaveChallenge(session Session, now uint64) error {
	return s.updateState(func(next *state) error {
		removeExpiredSessions(next, now)
		if err := checkChallengeCapacity(next, session.ID); err != nil {
			return err
		}
		next.Sessions[session.ID] = copyValue(session)
		return appendEvent(next, audit.Event{
			Kind:         "challenge_created",
			ChallengeID:  session.ID,
			ActionDigest: session.Challenge.ActionDigest,
			Decision:     "issued",
			OccurredAt:   now,
		})
	})
}

// LoadChallenge retrieves one usable authorization request.
func (s *Store) LoadChallenge(id string, now uint64) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return Session{}, &protocol.Error{Code: "storage_unavailable"}
	}
	session, err := findSession(&s.data, id)
	if err != nil {
		return Session{}, err
	}
	if err := checkSession(session, now); err != nil {
		return Session{}, err
	}
	return copyValue(session), nil
}

// TrustSnapshot returns the current trusted metadata for verification.
func (s *Store) TrustSnapshot(now uint64) (registry.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return registry.Snapshot{}, &protocol.Error{Code: "storage_unavailable"}
	}
	if err := s.data.Registry.CheckFreshness(now); err != nil {
		return registry.Snapshot{}, err
	}
	return copyValue(s.data.Registry), nil
}

// CommitVerification atomically records a completed authorization.
func (s *Store) CommitVerification(id string, revision uint64, result protocol.Verification) (Receipt, error) {
	var receipt Receipt
	err := s.updateState(func(next *state) error {
		session, err := findSession(next, id)
		if err != nil {
			return err
		}
		// Time sampled by the caller can expire while this transaction waits for the lock.
		now := s.now()
		if err := checkCommit(next.Registry, session, revision, result, now); err != nil {
			return err
		}
		consumeSession(next, session)
		receipt = Receipt{
			ChallengeID:   id,
			ActionDigest:  result.ActionDigest,
			VerifiedAt:    now,
			ApprovalCount: len(result.ApproverFingerprints),
		}
		// Consumption and its success event must publish together or not at all.
		return appendEvent(next, audit.Event{
			Kind:                 "verification",
			ChallengeID:          id,
			ActionDigest:         result.ActionDigest,
			Decision:             "verified",
			OccurredAt:           now,
			ApproverFingerprints: result.ApproverFingerprints,
		})
	})
	return receipt, err
}

// RecordDenial persists a verification decision without retaining submitted credentials.
func (s *Store) RecordDenial(id, code string, now uint64) error {
	return s.updateState(func(next *state) error {
		return appendEvent(next, audit.Event{
			Kind:        "verification",
			ChallengeID: id,
			Decision:    code,
			OccurredAt:  now,
		})
	})
}

// RevokeCredential permanently records an administrative credential revocation.
func (s *Store) RevokeCredential(id string, now uint64) error {
	if err := registry.ValidateCredentialID(id); err != nil {
		return err
	}
	return s.updateState(func(next *state) error {
		for _, revoked := range next.Registry.Revoked {
			if revoked == id {
				return nil
			}
		}
		snapshot := next.Registry
		snapshot.Revoked = append(snapshot.Revoked, id)
		snapshot.Revision++
		if err := snapshot.ValidateStructure(); err != nil {
			return err
		}
		next.Registry = snapshot
		return appendEvent(next, audit.Event{Kind: "credential_revoked", Decision: "revoked", OccurredAt: now})
	})
}

// ReplaceRegistry installs an operator-supplied trust snapshot without undoing revocations.
func (s *Store) ReplaceRegistry(snapshot registry.Snapshot, now uint64) error {
	if err := snapshot.Validate(now); err != nil {
		return err
	}
	return s.updateState(func(next *state) error {
		snapshot = copyValue(snapshot)
		snapshot.Revoked = mergeRevocations(next.Registry.Revoked, snapshot.Revoked)
		snapshot.Revision = next.Registry.Revision + 1
		// Permanent revocations accumulate, so admission must check the merged snapshot.
		if err := snapshot.Validate(s.now()); err != nil {
			return err
		}
		next.Registry = snapshot
		return appendEvent(next, audit.Event{Kind: "registry_replaced", Decision: "updated", OccurredAt: now})
	})
}

// AuditEvents returns the most recent audit metadata.
func (s *Store) AuditEvents(limit int) []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		return []audit.Event{}
	}
	start := len(s.data.Audit) - limit
	if start < 0 {
		start = 0
	}
	return copyValue(s.data.Audit[start:])
}

// updateState controls one atomic state transaction.
func (s *Store) updateState(change func(*state) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return &protocol.Error{Code: "storage_unavailable"}
	}
	next := copyValue(s.data)
	if err := change(&next); err != nil {
		return err
	}
	if err := s.persistState(next); err != nil {
		var decision *protocol.Error
		if errors.As(err, &decision) && decision.Code == "storage_full" {
			return err
		}
		s.failed = true
		return &protocol.Error{Code: "storage_unavailable"}
	}
	s.data = next
	return nil
}

// checkCommit rejects decisions that became invalid during signature verification.
func checkCommit(snapshot registry.Snapshot, session Session, revision uint64, result protocol.Verification, now uint64) error {
	if err := snapshot.CheckFreshness(now); err != nil {
		return err
	}
	if snapshot.Revision != revision {
		return &protocol.Error{Code: "trust_changed"}
	}
	if err := checkSession(session, now); err != nil {
		return err
	}
	if now >= result.ValidUntil {
		return &protocol.Error{Code: "credential_expired"}
	}
	if result.ActionDigest != session.Challenge.ActionDigest || len(result.ApproverFingerprints) == 0 {
		return &protocol.Error{Code: "core_unavailable"}
	}
	return nil
}

// checkSession rejects consumed or expired requests.
func checkSession(session Session, now uint64) error {
	if session.Consumed {
		return &protocol.Error{Code: "replay"}
	}
	if now < session.Challenge.IssuedAt || now >= session.Challenge.ExpiresAt {
		return &protocol.Error{Code: "challenge_expired"}
	}
	return nil
}

// consumeSession removes action details after successful authorization.
func consumeSession(next *state, session Session) {
	session.Consumed = true
	session.Action = protocol.Action{}
	next.Sessions[session.ID] = session
}

// removeExpiredSessions bounds retention of authorization request data.
func removeExpiredSessions(next *state, now uint64) {
	for id, session := range next.Sessions {
		if now >= session.Challenge.ExpiresAt {
			delete(next.Sessions, id)
		}
	}
}

// appendEvent assigns the next audit sequence.
func appendEvent(next *state, event audit.Event) error {
	if len(next.Audit) >= maxAuditEvents {
		return &protocol.Error{Code: "storage_full"}
	}
	event.Sequence = uint64(len(next.Audit)) + 1
	next.Audit = append(next.Audit, event)
	return nil
}

// mergeRevocations preserves every previously revoked credential.
func mergeRevocations(previous, incoming []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(previous)+len(incoming))
	for _, id := range slices.Concat(previous, incoming) {
		if !seen[id] {
			seen[id] = true
			result = append(result, id)
		}
	}
	return result
}

// copyValue isolates slices and maps across repository boundaries.
func copyValue[T any](value T) T {
	bytes, err := json.Marshal(value)
	if err != nil {
		panic(err)
	} // Only internal, JSON-safe data types reach this helper.
	var result T
	if err := json.Unmarshal(bytes, &result); err != nil {
		panic(err)
	}
	return result
}
