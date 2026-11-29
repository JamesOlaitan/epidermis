// Package audit defines metadata recorded for service decisions.
package audit

type Event struct {
	Sequence             uint64   `json:"sequence"`
	Kind                 string   `json:"kind"`
	ChallengeID          string   `json:"challenge_id,omitempty"`
	ActionDigest         string   `json:"action_digest,omitempty"`
	Decision             string   `json:"decision"`
	OccurredAt           uint64   `json:"occurred_at"`
	ApproverFingerprints []string `json:"approver_fingerprints,omitempty"`
}
