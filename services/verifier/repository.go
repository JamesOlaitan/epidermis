package verifier

import (
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"github.com/JamesOlaitan/epidermis/services/storage"
)

// Repository contains only the state operations used by the authorization workflow.
// Consumption and its success event must commit atomically.
type Repository interface {
	SaveChallenge(storage.Session, uint64) error
	LoadChallenge(string, uint64) (storage.Session, error)
	TrustSnapshot(uint64) (registry.Snapshot, error)
	CommitVerification(string, uint64, protocol.Verification) (storage.Receipt, error)
	RecordDenial(string, string, uint64) error
}
