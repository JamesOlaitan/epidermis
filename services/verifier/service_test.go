package verifier

import (
	"context"
	"errors"
	"github.com/JamesOlaitan/epidermis/services/corebridge"
	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"github.com/JamesOlaitan/epidermis/services/storage"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testCore struct {
	verify func(protocol.VerifyInput) (protocol.Verification, error)
}

func (*testCore) ValidateSettings(context.Context, string, protocol.Policy, uint64) error { return nil }
func (*testCore) CreateChallenge(_ context.Context, audience string, _ protocol.Action, issued, expires uint64) (protocol.Challenge, error) {
	return protocol.Challenge{Audience: audience, Nonce: strings.Repeat("a", 64), IssuedAt: issued, ExpiresAt: expires, ActionDigest: strings.Repeat("b", 64)}, nil
}
func (c *testCore) Verify(_ context.Context, input protocol.VerifyInput) (protocol.Verification, error) {
	return c.verify(input)
}

func newTestService(t *testing.T, core *testCore, now func() uint64) (*Service, *storage.Store) {
	t.Helper()
	definitions := []policy.Definition{{ID: "transfer", ActionKind: "bank.transfer", TTLSeconds: 100,
		Approval: protocol.Policy{RequiredClaims: []protocol.Claim{{Kind: "role", Value: "approver"}}, MinDistinctApprovers: 1}}}
	policies, err := policy.New(context.Background(), core, "bank.example", definitions)
	if err != nil {
		t.Fatal(err)
	}
	store := storage.NewMemory(registry.Snapshot{Revision: 1, ValidUntil: 500, Issuers: []protocol.Issuer{}, Revoked: []string{}}, now)
	return New(core, policies, store, "bank.example", now), store
}

func createTestChallenge(t *testing.T, service *Service) CreatedChallenge {
	t.Helper()
	challenge, err := service.CreateChallenge(context.Background(), CreateRequest{PolicyID: "transfer", Action: protocol.Action{Kind: "bank.transfer", Fields: []protocol.Field{{"amount", "2500000000"}}}})
	if err != nil {
		t.Fatal(err)
	}
	return challenge
}

func TestVerifyUsesStoredRequestAndRecordsDecision(t *testing.T) {
	core := &testCore{verify: func(input protocol.VerifyInput) (protocol.Verification, error) {
		if input.Audience != "bank.example" || input.Action.Fields[0][1] != "2500000000" || input.Policy.RequiredClaims[0].Value != "approver" {
			t.Fatal("core did not receive server-selected request")
		}
		return protocol.Verification{ActionDigest: input.Challenge.ActionDigest, ApproverFingerprints: []string{strings.Repeat("c", 64)}, ValidUntil: input.Challenge.ExpiresAt}, nil
	}}
	service, store := newTestService(t, core, func() uint64 { return 100 })
	challenge := createTestChallenge(t, service)
	request := SubmitRequest{ChallengeID: challenge.ID, Presentations: []protocol.Presentation{{}}}
	if receipt, err := service.Verify(context.Background(), request); err != nil || receipt.ApprovalCount != 1 {
		t.Fatalf("%+v, %v", receipt, err)
	}
	if _, err := service.Verify(context.Background(), request); err == nil {
		t.Fatal("replay accepted")
	}
	if got := len(store.AuditEvents(100)); got != 3 {
		t.Fatalf("audit count=%d", got)
	}
}

func TestRejectedProofLeavesChallengeAvailable(t *testing.T) {
	core := &testCore{verify: func(protocol.VerifyInput) (protocol.Verification, error) {
		return protocol.Verification{}, &protocol.Error{Code: "invalid_presentation"}
	}}
	service, store := newTestService(t, core, func() uint64 { return 100 })
	challenge := createTestChallenge(t, service)
	_, err := service.Verify(context.Background(), SubmitRequest{ChallengeID: challenge.ID, Presentations: []protocol.Presentation{{}}})
	if err == nil {
		t.Fatal("rejected proof accepted")
	}
	if _, err := store.LoadChallenge(challenge.ID, 100); err != nil {
		t.Fatal("rejected proof consumed challenge")
	}
	if got := store.AuditEvents(1)[0].Decision; got != "invalid_presentation" {
		t.Fatalf("decision=%s", got)
	}
}

func TestAuthorityChangeDuringProofCheckRejectsCommit(t *testing.T) {
	core := &testCore{}
	service, store := newTestService(t, core, func() uint64 { return 100 })
	core.verify = func(input protocol.VerifyInput) (protocol.Verification, error) {
		if err := store.RevokeCredential(strings.Repeat("d", 64), 100); err != nil {
			t.Fatal(err)
		}
		return protocol.Verification{ActionDigest: input.Challenge.ActionDigest, ApproverFingerprints: []string{"holder"}, ValidUntil: 200}, nil
	}
	challenge := createTestChallenge(t, service)
	_, err := service.Verify(context.Background(), SubmitRequest{ChallengeID: challenge.ID, Presentations: []protocol.Presentation{{}}})
	var decision *protocol.Error
	if !errors.As(err, &decision) || decision.Code != "trust_changed" {
		t.Fatal(err)
	}
}

func TestSubmissionProofCountBoundary(t *testing.T) {
	for _, count := range []int{0, 1, 16, 17} {
		request := SubmitRequest{ChallengeID: strings.Repeat("a", 64), Presentations: make([]protocol.Presentation, count)}
		valid := count >= 1 && count <= 16
		if got := validateSubmission(request) == nil; got != valid {
			t.Fatalf("count=%d valid=%v", count, got)
		}
	}
}

func TestCreateChallengeRejectsWrongActionPolicy(t *testing.T) {
	service, _ := newTestService(t, &testCore{}, func() uint64 { return 100 })
	for _, request := range []CreateRequest{
		{PolicyID: "unknown", Action: protocol.Action{Kind: "bank.transfer"}},
		{PolicyID: "transfer", Action: protocol.Action{Kind: "password.change"}},
	} {
		if _, err := service.CreateChallenge(context.Background(), request); err == nil {
			t.Fatal("invalid policy selection accepted")
		}
	}
}

func TestIncompleteBridgeChallengeNeverReachesStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty-adapter")
	if err := os.WriteFile(path, []byte("#!/bin/sh\ncat >/dev/null\nprintf '{}'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	client, err := corebridge.New(path)
	if err != nil {
		t.Fatal(err)
	}
	service, store := newTestService(t, &testCore{}, func() uint64 { return 100 })
	service.core = client
	_, err = service.CreateChallenge(context.Background(), CreateRequest{PolicyID: "transfer", Action: protocol.Action{Kind: "bank.transfer", Fields: []protocol.Field{{"amount", "25"}}}})
	var decision *protocol.Error
	if !errors.As(err, &decision) || decision.Code != "core_unavailable" {
		t.Fatalf("got %v", err)
	}
	if len(store.AuditEvents(100)) != 0 {
		t.Fatal("incomplete bridge result created a session")
	}
}
