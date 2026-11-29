// Package protocol defines the JSON boundary with the Rust core.
package protocol

import (
	"context"
	"encoding/json"
	"errors"
)

type Claim struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type Action struct {
	Kind   string  `json:"kind"`
	Fields []Field `json:"fields"`
}

type Field [2]string

// UnmarshalJSON reads exactly one field name and value pair.
func (f *Field) UnmarshalJSON(data []byte) error {
	var pair []string
	if err := json.Unmarshal(data, &pair); err != nil {
		return err
	}
	if len(pair) != 2 {
		return errors.New("action field requires exactly two strings")
	}
	*f = Field{pair[0], pair[1]}
	return nil
}

type Challenge struct {
	Audience     string `json:"audience"`
	Nonce        string `json:"nonce"`
	IssuedAt     uint64 `json:"issued_at"`
	ExpiresAt    uint64 `json:"expires_at"`
	ActionDigest string `json:"action_digest"`
}

type CredentialBody struct {
	ID         string  `json:"id"`
	Issuer     string  `json:"issuer"`
	SubjectID  string  `json:"subject_id"`
	SubjectKey string  `json:"subject_key"`
	Claims     []Claim `json:"claims"`
	NotBefore  uint64  `json:"not_before"`
	ExpiresAt  uint64  `json:"expires_at"`
}

type Credential struct {
	Body      CredentialBody `json:"body"`
	Signature string         `json:"signature"`
}

type Presentation struct {
	Credential Credential `json:"credential"`
	Signature  string     `json:"signature"`
}

type Policy struct {
	RequiredClaims       []Claim `json:"required_claims"`
	MinDistinctApprovers int     `json:"min_distinct_approvers"`
}

type Issuer struct {
	ID                string   `json:"id"`
	PublicKey         string   `json:"public_key"`
	AllowedClaimKinds []string `json:"allowed_claim_kinds"`
	Active            bool     `json:"active"`
}

type Verification struct {
	ActionDigest         string   `json:"action_digest"`
	ApproverFingerprints []string `json:"approver_fingerprints"`
	ValidUntil           uint64   `json:"valid_until"`
}

type VerifyInput struct {
	Action        Action         `json:"action"`
	Challenge     Challenge      `json:"challenge"`
	Presentations []Presentation `json:"presentations"`
	Policy        Policy         `json:"policy"`
	Audience      string         `json:"audience"`
	Now           uint64         `json:"now"`
	Issuers       []Issuer       `json:"issuers"`
	Revoked       []string       `json:"revoked"`
}

// Core is the service's adapter port for Rust protocol rules.
type Core interface {
	ValidateSettings(context.Context, string, Policy, uint64) error
	CreateChallenge(context.Context, string, Action, uint64, uint64) (Challenge, error)
	Verify(context.Context, VerifyInput) (Verification, error)
}

// Error carries a stable decision code without echoing proof contents.
type Error struct {
	Code string `json:"code"`
}

func (e *Error) Error() string { return e.Code }
