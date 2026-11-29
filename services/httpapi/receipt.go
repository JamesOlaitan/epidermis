package httpapi

import (
	"net/http"

	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
)

func (a *API) receipt(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if registry.ValidateCredentialID(id) != nil {
		writeError(w, &protocol.Error{Code: "invalid_request"})
		return
	}
	result, err := a.store.LoadReceipt(id)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
