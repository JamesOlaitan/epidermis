package httpapi

import (
	"github.com/JamesOlaitan/epidermis/services/audit"
	"github.com/JamesOlaitan/epidermis/services/registry"
)

// Administration is the HTTP adapter's state contract, separate from authorization.
type Administration interface {
	RevokeCredential(string, uint64) error
	ReplaceRegistry(registry.Snapshot, uint64) error
	AuditEvents(int) []audit.Event
}
