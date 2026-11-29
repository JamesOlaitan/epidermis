package corebridge

import (
	"context"
	"errors"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecodeResponseRequiresReadableDecision(t *testing.T) {
	if _, err := decodeResponse([]byte(`{"valid":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeResponse([]byte(`{"error":{"code":"invalid_presentation"}}`)); err == nil {
		t.Fatal("core rejection accepted")
	}
	if _, err := decodeResponse([]byte(`invalid json`)); err == nil {
		t.Fatal("invalid core output accepted")
	}
}

func TestAdapterRequiresExistingExecutable(t *testing.T) {
	if _, err := New(t.TempDir() + "/missing-core"); err == nil {
		t.Fatal("missing executable accepted")
	}
}

func TestClientRejectsOversizedInputBeforeStartingTheProcess(t *testing.T) {
	client := &Client{path: "missing-process", slots: make(chan struct{}, 1), timeout: time.Second}
	_, err := client.call(context.Background(), strings.Repeat("a", protocol.BridgeRequestLimit()))
	var decision *protocol.Error
	if !errors.As(err, &decision) || decision.Code != "request_too_large" {
		t.Fatalf("got %v", err)
	}
}

func TestOperationsRequireTheirOwnCompleteResult(t *testing.T) {
	digest, nonce := strings.Repeat("b", 64), strings.Repeat("a", 64)
	validChallenge := `{"challenge":{"audience":"bank.example","nonce":"` + nonce + `","issued_at":100,"expires_at":200,"action_digest":"` + digest + `"}}`
	validVerification := `{"verification":{"action_digest":"` + digest + `","approver_fingerprints":["` + nonce + `"],"valid_until":200}}`
	input := protocol.VerifyInput{Now: 100, Challenge: protocol.Challenge{ActionDigest: digest, ExpiresAt: 200}, Presentations: []protocol.Presentation{{}}}
	for _, test := range []struct {
		name, output string
		valid        bool
	}{
		{"empty_object", `{}`, false},
		{"null", `null`, false},
		{"missing_challenge", `{"valid":true}`, false},
		{"empty_challenge", `{"challenge":{}}`, false},
		{"missing_nonce", strings.Replace(validChallenge, nonce, "", 1), false},
		{"zero_nonce", strings.Replace(validChallenge, nonce, strings.Repeat("0", 64), 1), false},
		{"wrong_audience", strings.Replace(validChallenge, "bank.example", "other.example", 1), false},
		{"wrong_expiry", strings.Replace(validChallenge, `"expires_at":200`, `"expires_at":201`, 1), false},
		{"valid_challenge", validChallenge, true},
	} {
		t.Run("challenge_"+test.name, func(t *testing.T) {
			client := responseClient(t, test.output)
			result, err := client.CreateChallenge(context.Background(), "bank.example", protocol.Action{}, 100, 200)
			if (err == nil) != test.valid {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if err != nil {
				assertCoreUnavailable(t, err)
			}
		})
	}
	for _, test := range []struct {
		name, output string
		valid        bool
	}{
		{"missing", `{}`, false},
		{"wrong_operation", validChallenge, false},
		{"empty", `{"verification":{}}`, false},
		{"missing_approvers", strings.Replace(validVerification, `["`+nonce+`"]`, `[]`, 1), false},
		{"wrong_digest", strings.Replace(validVerification, digest, nonce, 1), false},
		{"expired", strings.Replace(validVerification, `"valid_until":200`, `"valid_until":100`, 1), false},
		{"valid", validVerification, true},
	} {
		t.Run("verification_"+test.name, func(t *testing.T) {
			_, err := responseClient(t, test.output).Verify(context.Background(), input)
			if (err == nil) != test.valid {
				t.Fatalf("err=%v", err)
			}
			if err != nil {
				assertCoreUnavailable(t, err)
			}
		})
	}
}

func TestDecodeResponseRejectsAmbiguousDecisions(t *testing.T) {
	for _, output := range []string{`{}`, `null`, `{"valid":true,"challenge":{}}`, `{"valid":true,"error":{"code":"invalid_policy"}}`, `{"valid":true,"extra":1}`, `{"error":{}}`, `{"valid":true} {}`} {
		_, err := decodeResponse([]byte(output))
		assertCoreUnavailable(t, err)
	}
}

func responseClient(t *testing.T, output string) *Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "adapter")
	if err := os.WriteFile(path, []byte("#!/bin/sh\ncat >/dev/null\nprintf '%s' '"+output+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	client, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func assertCoreUnavailable(t *testing.T, err error) {
	t.Helper()
	var decision *protocol.Error
	if !errors.As(err, &decision) || decision.Code != "core_unavailable" {
		t.Fatalf("got %v", err)
	}
}
