package storage

import (
	"github.com/JamesOlaitan/epidermis/services/protocol"
)

// checkChallengeCapacity rejects a duplicate or unstoreable request.
func checkChallengeCapacity(next *state, id string) error {
	if _, exists := next.Sessions[id]; exists {
		return &protocol.Error{Code: "challenge_exists"}
	}
	if len(next.Sessions) >= maxSessions {
		return &protocol.Error{Code: "storage_full"}
	}
	return nil
}

// findSession retrieves a transaction's server-owned request.
func findSession(next *state, id string) (Session, error) {
	session, exists := next.Sessions[id]
	if !exists {
		return Session{}, &protocol.Error{Code: "challenge_not_found"}
	}
	return session, nil
}
