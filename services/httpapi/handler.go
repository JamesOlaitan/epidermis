// Package httpapi exposes the service facade over authenticated HTTP.
package httpapi

import (
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"github.com/JamesOlaitan/epidermis/services/storage"
	"github.com/JamesOlaitan/epidermis/services/verifier"
	"net/http"
	"strconv"
)

type Records interface {
	Administration
	LoadReceipt(string) (storage.Receipt, error)
}

type API struct {
	verifier *verifier.Service
	store    Records
	now      func() uint64
}

// New constructs the application's HTTP routes.
func New(service *verifier.Service, store Records, keys Keys, now func() uint64) http.Handler {
	api := &API{verifier: service, store: store, now: now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", api.health)
	mux.HandleFunc("POST /v1/challenges", keys.authorize(false, api.createChallenge))
	mux.HandleFunc("POST /v1/verifications", keys.authorize(false, api.verify))
	mux.HandleFunc("GET /v1/verifications/{id}", keys.authorize(false, api.receipt))
	mux.HandleFunc("GET /v1/wallet/requests/{id}", api.approvalRequest)
	mux.HandleFunc("POST /v1/admin/revocations", keys.authorize(true, api.revokeCredential))
	mux.HandleFunc("PUT /v1/admin/registry", keys.authorize(true, api.replaceRegistry))
	mux.HandleFunc("GET /v1/admin/audit", keys.authorize(true, api.auditEvents))
	return mux
}

// approvalRequest lets a wallet review one nonce-addressed request without a backend API key.
func (a *API) approvalRequest(w http.ResponseWriter, r *http.Request) {
	result, err := a.verifier.LoadApprovalRequest(r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// health reports process liveness.
func (a *API) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "alive"})
}

// createChallenge controls the HTTP challenge creation request.
func (a *API) createChallenge(w http.ResponseWriter, r *http.Request) {
	var request verifier.CreateRequest
	if err := readJSON(w, r, &request); err != nil {
		writeError(w, err)
		return
	}
	result, err := a.verifier.CreateChallenge(r.Context(), request)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

// verify controls the HTTP approval submission request.
func (a *API) verify(w http.ResponseWriter, r *http.Request) {
	var request verifier.SubmitRequest
	if err := readJSON(w, r, &request); err != nil {
		writeError(w, err)
		return
	}
	result, err := a.verifier.Verify(r.Context(), request)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// revokeCredential controls the HTTP revocation request.
func (a *API) revokeCredential(w http.ResponseWriter, r *http.Request) {
	var request struct {
		CredentialID string `json:"credential_id"`
	}
	if err := readJSON(w, r, &request); err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.RevokeCredential(request.CredentialID, a.now()); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// replaceRegistry controls the HTTP trust metadata update.
func (a *API) replaceRegistry(w http.ResponseWriter, r *http.Request) {
	var snapshot registry.Snapshot
	if err := readJSON(w, r, &snapshot); err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.ReplaceRegistry(snapshot, a.now()); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

// auditEvents controls retrieval of recent audit metadata.
func (a *API) auditEvents(w http.ResponseWriter, r *http.Request) {
	limit, err := auditLimit(r.URL.Query().Get("limit"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a.store.AuditEvents(limit))
}

// auditLimit validates the bounded audit page size.
func auditLimit(value string) (int, error) {
	if value == "" {
		return 100, nil
	}
	limit, err := strconv.Atoi(value)
	if err != nil || limit < 1 || limit > 1000 {
		return 0, &protocol.Error{Code: "invalid_request"}
	}
	return limit, nil
}
