// Package registry defines the trusted issuer snapshot supplied by an operator.
package registry

import (
	"encoding/hex"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"strings"
)

type Snapshot struct {
	Revision   uint64            `json:"revision"`
	ValidUntil uint64            `json:"valid_until"`
	Issuers    []protocol.Issuer `json:"issuers"`
	Revoked    []string          `json:"revoked"`
}

// Validate checks the service metadata envelope for a trust snapshot.
func (s Snapshot) Validate(now uint64) error {
	if err := s.ValidateStructure(); err != nil {
		return err
	}
	return s.CheckFreshness(now)
}

// ValidateStructure rejects metadata that cannot be transported to the Rust verifier.
func (s Snapshot) ValidateStructure() error {
	if s.Issuers == nil || s.Revoked == nil || len(s.Issuers) > 128 {
		return &protocol.Error{Code: "invalid_registry"}
	}
	seen := make(map[string]bool)
	for _, issuer := range s.Issuers {
		if issuer.ID == "" || len(issuer.ID) > 256 || seen[issuer.ID] {
			return &protocol.Error{Code: "invalid_registry"}
		}
		seen[issuer.ID] = true
		if !validHex(issuer.PublicKey) || issuer.PublicKey == "" || len(issuer.PublicKey) > 1024 {
			return &protocol.Error{Code: "invalid_registry"}
		}
		if !validClaimKinds(issuer.AllowedClaimKinds) {
			return &protocol.Error{Code: "invalid_registry"}
		}
	}
	for _, id := range s.Revoked {
		if err := ValidateCredentialID(id); err != nil {
			return err
		}
	}
	if err := protocol.CheckJSONSize(s, protocol.MaxJSONBytes); err != nil {
		return &protocol.Error{Code: "registry_too_large"}
	}
	return nil
}

// validClaimKinds requires an explicit list even when an issuer has no capabilities.
func validClaimKinds(kinds []string) bool {
	if kinds == nil {
		return false
	}
	seen := make(map[string]bool)
	for _, kind := range kinds {
		if kind == "" || len(kind) > 128 || seen[kind] {
			return false
		}
		seen[kind] = true
	}
	return true
}

// CheckFreshness rejects an expired trust snapshot.
func (s Snapshot) CheckFreshness(now uint64) error {
	if now >= s.ValidUntil {
		return &protocol.Error{Code: "trust_unavailable"}
	}
	return nil
}

// ValidateCredentialID checks the canonical identifier accepted by administrative APIs.
func ValidateCredentialID(id string) error {
	if len(id) != 64 || !validHex(id) {
		return &protocol.Error{Code: "invalid_credential_id"}
	}
	return nil
}

// validHex recognizes the canonical service transport encoding.
func validHex(value string) bool {
	if strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
