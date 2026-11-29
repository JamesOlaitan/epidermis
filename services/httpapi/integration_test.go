package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/JamesOlaitan/epidermis/services/audit"
	"github.com/JamesOlaitan/epidermis/services/corebridge"
	"github.com/JamesOlaitan/epidermis/services/httpapi"
	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"github.com/JamesOlaitan/epidermis/services/storage"
	"github.com/JamesOlaitan/epidermis/services/verifier"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type integrationAPI struct {
	server                            *httptest.Server
	now                               uint64
	apiToken, adminToken, fixturePath string
}
type fixture struct {
	Issuers       []protocol.Issuer       `json:"issuers"`
	Presentations []protocol.Presentation `json:"presentations"`
}

func newIntegrationAPI(t *testing.T) integrationAPI {
	t.Helper()
	path, fixturePath := os.Getenv("EPIDERMIS_BRIDGE"), os.Getenv("EPIDERMIS_FIXTURE")
	if path == "" || fixturePath == "" {
		t.Skip("use make -C services test to run the real Rust/Go integration")
	}
	core, err := corebridge.New(path)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().Unix())
	definition := policy.Definition{ID: "treasury-transfer", ActionKind: "bank.transfer", TTLSeconds: 180,
		Approval: protocol.Policy{RequiredClaims: []protocol.Claim{{Kind: "role", Value: "treasury_approver"}}, MinDistinctApprovers: 2}}
	policies, err := policy.New(context.Background(), core, "bank.example", []policy.Definition{definition})
	if err != nil {
		t.Fatal(err)
	}
	clock := func() uint64 { return now }
	store, err := storage.OpenFile(filepath.Join(t.TempDir(), "state.json"), registry.Snapshot{ValidUntil: now + 600, Issuers: []protocol.Issuer{}, Revoked: []string{}}, clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	apiToken, adminToken := strings.Repeat("a", 32), strings.Repeat("b", 32)
	keys, err := httpapi.NewKeys(apiToken, adminToken)
	if err != nil {
		t.Fatal(err)
	}
	service := verifier.New(core, policies, store, "bank.example", clock)
	server := httptest.NewServer(httpapi.New(service, store, keys, clock))
	t.Cleanup(server.Close)
	return integrationAPI{server: server, now: now, apiToken: apiToken, adminToken: adminToken, fixturePath: fixturePath}
}

func (api integrationAPI) request(t *testing.T, method, path, token string, value any, expected int) []byte {
	t.Helper()
	input, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(method, api.server.URL+path, bytes.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := api.server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != expected {
		t.Fatalf("%s %s: status=%d body=%s", method, path, response.StatusCode, body)
	}
	return body
}

func (api integrationAPI) createChallenge(t *testing.T) verifier.CreatedChallenge {
	t.Helper()
	request := verifier.CreateRequest{PolicyID: "treasury-transfer", Action: protocol.Action{Kind: "bank.transfer", Fields: []protocol.Field{
		{"amount_minor", "2500000000"}, {"currency", "USD"}, {"destination_account", "US123456789"}, {"source_account", "US987654321"},
	}}}
	var challenge verifier.CreatedChallenge
	if err := json.Unmarshal(api.request(t, "POST", "/v1/challenges", api.apiToken, request, 201), &challenge); err != nil {
		t.Fatal(err)
	}
	return challenge
}

func (api integrationAPI) signedApprovals(t *testing.T, challenge protocol.Challenge) fixture {
	t.Helper()
	input, err := json.Marshal(challenge)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, api.fixturePath)
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("test wallet failed: %v", err)
	}
	var approvals fixture
	if err := json.Unmarshal(output, &approvals); err != nil {
		t.Fatal(err)
	}
	return approvals
}

func (api integrationAPI) installIssuer(t *testing.T, approvals fixture) {
	t.Helper()
	snapshot := registry.Snapshot{ValidUntil: api.now + 600, Issuers: approvals.Issuers, Revoked: []string{}}
	api.request(t, "PUT", "/v1/admin/registry", api.adminToken, snapshot, 200)
}

func TestHTTPVerifiesRealRustApprovalsAndRejectsReplay(t *testing.T) {
	api := newIntegrationAPI(t)
	challenge := api.createChallenge(t)
	approvals := api.signedApprovals(t, challenge.Challenge)
	request := verifier.SubmitRequest{ChallengeID: challenge.ID, Presentations: approvals.Presentations}
	assertDecision(t, api.request(t, "POST", "/v1/verifications", api.apiToken, request, 403), "untrusted_issuer")
	api.request(t, "PUT", "/v1/admin/registry", api.apiToken, registry.Snapshot{}, 401)
	api.installIssuer(t, approvals)
	tampered := append([]protocol.Presentation{}, approvals.Presentations...)
	tampered[0].Signature = strings.Repeat("0", len(tampered[0].Signature))
	assertDecision(t, api.request(t, "POST", "/v1/verifications", api.apiToken, verifier.SubmitRequest{ChallengeID: challenge.ID, Presentations: tampered}, 403), "invalid_presentation")
	var receipt storage.Receipt
	if err := json.Unmarshal(api.request(t, "POST", "/v1/verifications", api.apiToken, request, 200), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.ApprovalCount != 2 || receipt.ActionDigest != challenge.Challenge.ActionDigest {
		t.Fatalf("wrong receipt: %+v", receipt)
	}
	assertDecision(t, api.request(t, "POST", "/v1/verifications", api.apiToken, request, 409), "replay")
	var events []audit.Event
	body := api.request(t, "GET", "/v1/admin/audit", api.adminToken, nil, 200)
	if err := json.Unmarshal(body, &events); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "subject_id") || strings.Contains(string(body), "credential") || strings.Contains(string(body), "signature") {
		t.Fatal("audit retained submitted proof data")
	}
	verified := 0
	for _, event := range events {
		if event.Decision == "verified" {
			verified++
		}
	}
	if verified != 1 {
		t.Fatalf("successful audit events=%d", verified)
	}
}

func TestHTTPRejectsRevokedRealCredential(t *testing.T) {
	api := newIntegrationAPI(t)
	challenge := api.createChallenge(t)
	approvals := api.signedApprovals(t, challenge.Challenge)
	api.installIssuer(t, approvals)
	id := approvals.Presentations[0].Credential.Body.ID
	api.request(t, "POST", "/v1/admin/revocations", api.adminToken, map[string]string{"credential_id": id}, 200)
	assertDecision(t, api.request(t, "POST", "/v1/verifications", api.apiToken, verifier.SubmitRequest{ChallengeID: challenge.ID, Presentations: approvals.Presentations}, 403), "revoked_credential")
}

func assertDecision(t *testing.T, body []byte, expected string) {
	t.Helper()
	var decision struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &decision); err != nil {
		t.Fatal(err)
	}
	if decision.Error != expected {
		t.Fatalf("decision=%s, want %s", decision.Error, expected)
	}
}

func TestHTTPRejectsMalformedInactiveIssuerWithoutBreakingApprovals(t *testing.T) {
	api := newIntegrationAPI(t)
	challenge := api.createChallenge(t)
	approvals := api.signedApprovals(t, challenge.Challenge)
	api.installIssuer(t, approvals)
	invalid := registry.Snapshot{
		ValidUntil: api.now + 600,
		Issuers: append(append([]protocol.Issuer{}, approvals.Issuers...), protocol.Issuer{
			ID: "inactive-issuer", PublicKey: "ff", Active: false,
		}),
		Revoked: []string{},
	}
	assertDecision(t, api.request(t, "PUT", "/v1/admin/registry", api.adminToken, invalid, 400), "invalid_registry")
	api.request(t, "POST", "/v1/verifications", api.apiToken, verifier.SubmitRequest{
		ChallengeID: challenge.ID, Presentations: approvals.Presentations,
	}, 200)
}

func TestHTTPRevocationMergesRespectTheBridgeBudget(t *testing.T) {
	api := newIntegrationAPI(t)
	challenge := api.createChallenge(t)
	approvals := api.signedApprovals(t, challenge.Challenge)
	ids := make([]string, 16000)
	for index := range ids {
		ids[index] = fmt.Sprintf("%064x", index)
	}
	snapshot := registry.Snapshot{
		ValidUntil: api.now + 600,
		Issuers:    approvals.Issuers,
		Revoked:    ids[:8000],
	}
	api.request(t, "PUT", "/v1/admin/registry", api.adminToken, snapshot, 200)
	snapshot.Revoked = ids[8000:]
	assertDecision(t, api.request(t, "PUT", "/v1/admin/registry", api.adminToken, snapshot, 413), "registry_too_large")
	snapshot.Revoked = ids[8000:15000]
	api.request(t, "PUT", "/v1/admin/registry", api.adminToken, snapshot, 200)
	encoded, err := json.Marshal(struct {
		Presentations []protocol.Presentation `json:"presentations"`
		Revoked       []string                `json:"revoked"`
	}{approvals.Presentations, ids[:15000]})
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) <= protocol.MaxJSONBytes {
		t.Fatal("regression fixture did not exceed the old Rust request limit")
	}
	api.request(t, "POST", "/v1/verifications", api.apiToken, verifier.SubmitRequest{
		ChallengeID: challenge.ID, Presentations: approvals.Presentations,
	}, 200)
}
