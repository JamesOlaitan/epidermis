// Package storage owns the atomic boundary for challenges, trust metadata, and audit records.
package storage

import (
	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/protocol"
)

type Session struct {
	ID        string             `json:"id"`
	Action    protocol.Action    `json:"action"`
	Challenge protocol.Challenge `json:"challenge"`
	Policy    policy.Definition  `json:"policy"`
	Consumed  bool               `json:"consumed"`
}

type Receipt struct {
	ChallengeID   string `json:"challenge_id"`
	ActionDigest  string `json:"action_digest"`
	VerifiedAt    uint64 `json:"verified_at"`
	ApprovalCount int    `json:"approval_count"`
}
