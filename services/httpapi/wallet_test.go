package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"github.com/JamesOlaitan/epidermis/services/storage"
	"github.com/JamesOlaitan/epidermis/services/verifier"
)

func TestWalletRequestCapabilityReturnsOnlyPendingRequests(t *testing.T) {
	now := uint64(100)
	clock := func() uint64 { return now }
	store := storage.NewMemory(registry.Snapshot{}, clock)
	id := strings.Repeat("a", 64)
	session := storage.Session{
		ID:        id,
		Action:    protocol.Action{Kind: "transfer", Fields: []protocol.Field{{"amount", "25"}}},
		Challenge: protocol.Challenge{Nonce: id, Audience: "bank.example", IssuedAt: 100, ExpiresAt: 200},
		Policy:    policy.Definition{Approval: protocol.Policy{RequiredClaims: []protocol.Claim{}, MinDistinctApprovers: 2}},
	}
	if err := store.SaveChallenge(session, now); err != nil {
		t.Fatal(err)
	}
	keys, err := NewKeys(strings.Repeat("a", 32), strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	handler := New(verifier.New(nil, nil, store, "bank.example", clock), store, keys, clock)
	for _, test := range []struct {
		name, requestID string
		time            uint64
		consumed        bool
		status          int
	}{
		{"pending", id, 199, false, 200},
		{"invalid", id[:63], 100, false, 400},
		{"unknown", strings.Repeat("b", 64), 100, false, 404},
		{"expired_boundary", id, 200, false, 410},
		{"consumed", id, 100, true, 409},
	} {
		t.Run(test.name, func(t *testing.T) {
			now = test.time
			if test.consumed {
				// A stored consumed request is no longer a usable review capability.
				session.Consumed = true
				store = storage.NewMemory(registry.Snapshot{}, clock)
				if err := store.SaveChallenge(session, 100); err != nil {
					t.Fatal(err)
				}
				handler = New(verifier.New(nil, nil, store, "bank.example", clock), store, keys, clock)
			}
			request := httptest.NewRequest("GET", "/v1/wallet/requests/"+test.requestID, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status=%d body=%s", response.Code, response.Body)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("capability response may be cached")
			}
			if test.status == 200 {
				var loaded verifier.CreatedChallenge
				if err := json.Unmarshal(response.Body.Bytes(), &loaded); err != nil {
					t.Fatal(err)
				}
				if loaded.ID != id || loaded.Action.Fields[0][1] != "25" || loaded.RequiredApprovers != 2 {
					t.Fatal("wallet did not receive saved decision context")
				}
			}
		})
	}
}
