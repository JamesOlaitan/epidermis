package storage

import "github.com/JamesOlaitan/epidermis/services/protocol"

// LoadReceipt recovers a committed decision while its success audit record is retained.
func (s *Store) LoadReceipt(id string) (Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return Receipt{}, &protocol.Error{Code: "storage_unavailable"}
	}

	for i := len(s.data.Audit) - 1; i >= 0; i-- {
		event := s.data.Audit[i]
		if event.ChallengeID == id && event.Kind == "verification" && event.Decision == "verified" {
			return Receipt{
				ChallengeID:   id,
				ActionDigest:  event.ActionDigest,
				VerifiedAt:    event.OccurredAt,
				ApprovalCount: len(event.ApproverFingerprints),
			}, nil
		}
	}
	return Receipt{}, &protocol.Error{Code: "receipt_not_found"}
}
