package httpapi

import (
	"encoding/json"
	"errors"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"io"
	"mime"
	"net/http"
)

// readJSON reads exactly one bounded request object.
func readJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return &protocol.Error{Code: "unsupported_media_type"}
	}
	r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxJSONBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return decodeError(err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return decodeError(err)
	}
	// JSON escaping can enlarge a decoded body when the bridge encodes it again.
	return protocol.CheckJSONSize(destination, protocol.MaxJSONBytes)
}

// decodeError maps invalid JSON into a public transport error.
func decodeError(err error) error {
	var size *http.MaxBytesError
	if errors.As(err, &size) {
		return &protocol.Error{Code: "request_too_large"}
	}
	return &protocol.Error{Code: "invalid_request"}
}

// writeJSON emits a service response.
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// writeError emits a stable decision without internal exception text.
func writeError(w http.ResponseWriter, err error) {
	var decision *protocol.Error
	if !errors.As(err, &decision) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
		return
	}
	writeJSON(w, statusCode(decision.Code), map[string]string{"error": decision.Code})
}

// statusCode chooses the HTTP status for a public decision.
func statusCode(code string) int {
	switch code {
	case "invalid_request", "invalid_action", "invalid_action_or_challenge", "invalid_registry", "invalid_credential_id", "unknown_policy":
		return http.StatusBadRequest
	case "challenge_not_found", "receipt_not_found":
		return http.StatusNotFound
	case "replay", "trust_changed", "challenge_exists":
		return http.StatusConflict
	case "challenge_expired", "credential_expired":
		return http.StatusGone
	case "unsupported_media_type":
		return http.StatusUnsupportedMediaType
	case "request_too_large", "registry_too_large":
		return http.StatusRequestEntityTooLarge
	case "core_unavailable", "trust_unavailable", "storage_unavailable", "storage_full", "internal_error", "invalid_policy", "invalid_settings":
		return http.StatusServiceUnavailable
	default:
		return http.StatusForbidden
	}
}
