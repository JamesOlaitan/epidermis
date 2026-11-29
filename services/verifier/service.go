// Package verifier controls the challenge and approval workflows.
package verifier

import (
	"context"
	"errors"
	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"github.com/JamesOlaitan/epidermis/services/storage"
)

type Service struct {
	core     protocol.Core
	policies *policy.Catalog
	store    Repository
	audience string
	now      func() uint64
}

type CreateRequest struct {
	PolicyID string          `json:"policy_id"`
	Action   protocol.Action `json:"action"`
}

type CreatedChallenge struct {
	ID                string             `json:"id"`
	Action            protocol.Action    `json:"action"`
	Challenge         protocol.Challenge `json:"challenge"`
	RequiredClaims    []protocol.Claim   `json:"required_claims"`
	RequiredApprovers int                `json:"required_approvers"`
}

type SubmitRequest struct {
	ChallengeID   string                  `json:"challenge_id"`
	Presentations []protocol.Presentation `json:"presentations"`
}

// New composes the verifier's required dependencies.
func New(core protocol.Core, policies *policy.Catalog, store Repository, audience string, now func() uint64) *Service {
	return &Service{
		core:     core,
		policies: policies,
		store:    store,
		audience: audience,
		now:      now,
	}
}

// CreateChallenge binds an action to its server-configured approval policy.
func (s *Service) CreateChallenge(ctx context.Context, request CreateRequest) (CreatedChallenge, error) {
	definition, err := s.policies.Resolve(request.PolicyID, request.Action.Kind)
	if err != nil {
		return CreatedChallenge{}, err
	}
	challenge, err := s.createProtocolChallenge(ctx, request.Action, definition)
	if err != nil {
		return CreatedChallenge{}, err
	}
	if err := s.saveChallenge(request.Action, definition, challenge); err != nil {
		return CreatedChallenge{}, err
	}
	return approvalRequest(request.Action, definition, challenge), nil
}

// LoadApprovalRequest exposes only a still-pending request to its nonce holder.
func (s *Service) LoadApprovalRequest(id string) (CreatedChallenge, error) {
	if registry.ValidateCredentialID(id) != nil {
		return CreatedChallenge{}, &protocol.Error{Code: "invalid_request"}
	}
	session, err := s.store.LoadChallenge(id, s.now())
	if err != nil {
		return CreatedChallenge{}, err
	}
	return approvalRequest(session.Action, session.Policy, session.Challenge), nil
}

// approvalRequest keeps creation and wallet retrieval on the same display contract.
func approvalRequest(action protocol.Action, definition policy.Definition, challenge protocol.Challenge) CreatedChallenge {
	return CreatedChallenge{
		ID:                challenge.Nonce,
		Action:            action,
		Challenge:         challenge,
		RequiredClaims:    definition.Approval.RequiredClaims,
		RequiredApprovers: definition.Approval.MinDistinctApprovers,
	}
}

// createProtocolChallenge obtains the Rust protocol challenge.
func (s *Service) createProtocolChallenge(ctx context.Context, action protocol.Action, definition policy.Definition) (protocol.Challenge, error) {
	now := s.now()
	return s.core.CreateChallenge(ctx, s.audience, action, now, now+definition.TTLSeconds)
}

// saveChallenge registers the exact request the server issued.
func (s *Service) saveChallenge(action protocol.Action, definition policy.Definition, challenge protocol.Challenge) error {
	return s.store.SaveChallenge(storage.Session{
		ID:        challenge.Nonce,
		Action:    action,
		Challenge: challenge,
		Policy:    definition,
	}, s.now())
}

// Verify accepts approvals only for a saved, server-issued request.
func (s *Service) Verify(ctx context.Context, request SubmitRequest) (storage.Receipt, error) {
	if err := validateSubmission(request); err != nil {
		return storage.Receipt{}, err
	}
	session, err := s.store.LoadChallenge(request.ChallengeID, s.now())
	if err != nil {
		return s.recordDenial(request.ChallengeID, err)
	}
	snapshot, err := s.store.TrustSnapshot(s.now())
	if err != nil {
		return s.recordDenial(request.ChallengeID, err)
	}
	result, err := s.verifyApprovals(ctx, session, request.Presentations, snapshot)
	if err != nil {
		return s.recordDenial(request.ChallengeID, err)
	}
	receipt, err := s.store.CommitVerification(session.ID, snapshot.Revision, result)
	if err != nil {
		return s.recordDenial(request.ChallengeID, err)
	}
	return receipt, nil
}

// validateSubmission bounds proof work before invoking the core.
func validateSubmission(request SubmitRequest) error {
	if registry.ValidateCredentialID(request.ChallengeID) != nil || len(request.Presentations) == 0 || len(request.Presentations) > 16 {
		return &protocol.Error{Code: "invalid_request"}
	}
	return nil
}

// verifyApprovals prevents submitted proofs from replacing the saved action or policy.
func (s *Service) verifyApprovals(ctx context.Context, session storage.Session, presentations []protocol.Presentation, snapshot registry.Snapshot) (protocol.Verification, error) {
	// Only the proofs come from the submission; all decision context is server-owned.
	return s.core.Verify(ctx, protocol.VerifyInput{
		Action:        session.Action,
		Challenge:     session.Challenge,
		Presentations: presentations,
		Policy:        session.Policy.Approval,
		Audience:      s.audience,
		Now:           s.now(),
		Issuers:       snapshot.Issuers,
		Revoked:       snapshot.Revoked,
	})
}

// recordDenial persists the stable code for a rejected verification.
func (s *Service) recordDenial(id string, failure error) (storage.Receipt, error) {
	code := "internal_error"
	var decision *protocol.Error
	if errors.As(failure, &decision) {
		code = decision.Code
	}
	if err := s.store.RecordDenial(id, code, s.now()); err != nil {
		return storage.Receipt{}, err
	}
	return storage.Receipt{}, failure
}
