package httpapi

import (
	"github.com/JamesOlaitan/epidermis/services/registry"
	"github.com/JamesOlaitan/epidermis/services/storage"
	"github.com/JamesOlaitan/epidermis/services/verifier"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTokensRequireLengthAndRoleSeparation(t *testing.T) {
	api := strings.Repeat("a", 32)
	admin := strings.Repeat("b", 32)
	keys, err := NewKeys(api, admin)
	if err != nil {
		t.Fatal(err)
	}
	if !keys.matchesToken("Bearer "+api, false) || keys.matchesToken("Bearer "+api, true) {
		t.Fatal("role separation failed")
	}
	if _, err := NewKeys(api[:31], admin); err == nil {
		t.Fatal("short token accepted")
	}
	if _, err := NewKeys(api, api); err == nil {
		t.Fatal("shared role credential accepted")
	}
}

func TestProtectedRoutesRejectWrongRole(t *testing.T) {
	keys, err := NewKeys(strings.Repeat("a", 32), strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	store := storage.NewMemory(registry.Snapshot{}, func() uint64 { return 100 })
	handler := New(nil, store, keys, func() uint64 { return 100 })
	for _, test := range []struct {
		method, path, token string
		status              int
	}{
		{"POST", "/v1/challenges", "", 401},
		{"GET", "/v1/admin/audit", strings.Repeat("a", 32), 401},
		{"GET", "/v1/admin/audit", strings.Repeat("b", 32), 200},
		{"GET", "/healthz", "", 200},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		request.Header.Set("Authorization", "Bearer "+test.token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("%s status=%d", test.path, response.Code)
		}
	}
}

func TestJSONTransportRejectsAmbiguousOrOversizedRequests(t *testing.T) {
	for _, test := range []struct {
		name, input, media string
		valid              bool
	}{
		{"valid", `{"policy_id":"transfer","action":{"kind":"transfer","fields":[["amount","10"]]}}`, "application/json", true},
		{"unknown_field", `{"policy_id":"transfer","unexpected":1}`, "application/json", false},
		{"trailing_object", `{} {}`, "application/json", false},
		{"oversized", `{"policy_id":"` + strings.Repeat("a", 1<<20) + `"}`, "application/json", false},
		{"expanded_by_encoding", `{"policy_id":"` + strings.Repeat("<", 200000) + `"}`, "application/json", false},
		{"extra_tuple_value", `{"action":{"kind":"transfer","fields":[["amount","10","hidden"]]}}`, "application/json", false},
		{"wrong_media", `{}`, "text/plain", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.input))
			request.Header.Set("Content-Type", test.media)
			var destination verifier.CreateRequest
			if got := readJSON(httptest.NewRecorder(), request, &destination) == nil; got != test.valid {
				t.Fatalf("valid=%v", got)
			}
		})
	}
}

func TestAuditLimitBoundary(t *testing.T) {
	for _, test := range []struct {
		input string
		valid bool
	}{{"", true}, {"1", true}, {"1000", true}, {"0", false}, {"1001", false}, {"-1", false}} {
		if got := func() bool { _, err := auditLimit(test.input); return err == nil }(); got != test.valid {
			t.Fatalf("%s valid=%v", test.input, got)
		}
	}
}
