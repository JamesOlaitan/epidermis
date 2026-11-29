package httpapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

type Keys struct {
	api   [32]byte
	admin [32]byte
}

// NewKeys prepares separate credentials for application and administrative requests.
func NewKeys(apiToken, adminToken string) (Keys, error) {
	if len(apiToken) < 32 || len(adminToken) < 32 || apiToken == adminToken {
		return Keys{}, errors.New("distinct API and admin tokens of at least 32 characters are required")
	}
	return Keys{api: sha256.Sum256([]byte(apiToken)), admin: sha256.Sum256([]byte(adminToken))}, nil
}

// authorize permits only the credential assigned to the route's role.
func (k Keys) authorize(admin bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !k.matchesToken(r.Header.Get("Authorization"), admin) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

// matchesToken compares a bearer credential against the selected role.
func (k Keys) matchesToken(header string, admin bool) bool {
	if !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	provided := sha256.Sum256([]byte(strings.TrimPrefix(header, "Bearer ")))
	expected := k.api
	if admin {
		expected = k.admin
	}
	return subtle.ConstantTimeCompare(provided[:], expected[:]) == 1
}
