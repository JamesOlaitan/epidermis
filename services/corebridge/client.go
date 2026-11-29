// Package corebridge calls the Rust protocol adapter through a bounded subprocess.
package corebridge

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
)

type Client struct {
	path    string
	slots   chan struct{}
	timeout time.Duration
}

type response struct {
	Valid        *bool                  `json:"valid"`
	Challenge    *protocol.Challenge    `json:"challenge"`
	Verification *protocol.Verification `json:"verification"`
	Error        *protocol.Error        `json:"error"`
}

// New constructs an adapter for an explicit executable path.
func New(path string) (*Client, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	resolved, err := exec.LookPath(absolute)
	if err != nil {
		return nil, err
	}
	return &Client{path: resolved, slots: make(chan struct{}, 2), timeout: 15 * time.Second}, nil
}

// ValidateSettings delegates policy configuration checks to Rust.
func (c *Client) ValidateSettings(ctx context.Context, audience string, policy protocol.Policy, ttl uint64) error {
	result, err := c.call(ctx, map[string]any{"operation": "validate_settings", "audience": audience, "policy": policy, "ttl_seconds": ttl})
	if err != nil {
		return err
	}
	if result.Valid == nil || !*result.Valid {
		return &protocol.Error{Code: "core_unavailable"}
	}
	return nil
}

// CreateChallenge delegates challenge construction to Rust.
func (c *Client) CreateChallenge(ctx context.Context, audience string, action protocol.Action, issuedAt, expiresAt uint64) (protocol.Challenge, error) {
	result, err := c.call(ctx, map[string]any{"operation": "create_challenge", "audience": audience, "action": action, "issued_at": issuedAt, "expires_at": expiresAt})
	if err != nil {
		return protocol.Challenge{}, err
	}
	if err := validateChallengeResult(result.Challenge, audience, issuedAt, expiresAt); err != nil {
		return protocol.Challenge{}, err
	}
	return *result.Challenge, nil
}

// Verify delegates approval validation to Rust.
func (c *Client) Verify(ctx context.Context, input protocol.VerifyInput) (protocol.Verification, error) {
	request := struct {
		Operation string `json:"operation"`
		protocol.VerifyInput
	}{Operation: "verify", VerifyInput: input}
	result, err := c.call(ctx, request)
	if err != nil {
		return protocol.Verification{}, err
	}
	if err := validateVerificationResult(result.Verification, input); err != nil {
		return protocol.Verification{}, err
	}
	return *result.Verification, nil
}

// validateChallengeResult rejects missing or mismatched output before a session can be saved.
func validateChallengeResult(result *protocol.Challenge, audience string, issuedAt, expiresAt uint64) error {
	if result == nil {
		return &protocol.Error{Code: "core_unavailable"}
	}
	if audience == "" || result.Audience != audience || result.IssuedAt != issuedAt || result.ExpiresAt != expiresAt || issuedAt >= expiresAt {
		return &protocol.Error{Code: "core_unavailable"}
	}
	if registry.ValidateCredentialID(result.Nonce) != nil || result.Nonce == strings.Repeat("0", 64) || registry.ValidateCredentialID(result.ActionDigest) != nil {
		return &protocol.Error{Code: "core_unavailable"}
	}
	return nil
}

// validateVerificationResult requires a complete decision for the submitted challenge.
func validateVerificationResult(result *protocol.Verification, input protocol.VerifyInput) error {
	if result == nil || result.ActionDigest != input.Challenge.ActionDigest || registry.ValidateCredentialID(result.ActionDigest) != nil ||
		result.ValidUntil <= input.Now || result.ValidUntil > input.Challenge.ExpiresAt ||
		len(result.ApproverFingerprints) == 0 || len(result.ApproverFingerprints) != len(input.Presentations) {
		return &protocol.Error{Code: "core_unavailable"}
	}
	seen := make(map[string]bool)
	for _, fingerprint := range result.ApproverFingerprints {
		if registry.ValidateCredentialID(fingerprint) != nil || seen[fingerprint] {
			return &protocol.Error{Code: "core_unavailable"}
		}
		seen[fingerprint] = true
	}
	return nil
}

// call controls one bounded adapter invocation.
func (c *Client) call(ctx context.Context, request any) (response, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	if err := c.acquireSlot(ctx); err != nil {
		return response{}, err
	}
	defer func() { <-c.slots }()
	input, err := json.Marshal(request)
	if err != nil {
		return response{}, err
	}
	if len(input) > protocol.BridgeRequestLimit() {
		return response{}, &protocol.Error{Code: "request_too_large"}
	}
	output, err := c.runProcess(ctx, input)
	if err != nil {
		return response{}, err
	}
	return decodeResponse(output)
}

// acquireSlot reserves subprocess capacity.
func (c *Client) acquireSlot(ctx context.Context) error {
	select {
	case c.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return &protocol.Error{Code: "core_unavailable"}
	}
}

// runProcess obtains the output of one core request.
func (c *Client) runProcess(ctx context.Context, input []byte) ([]byte, error) {
	command := exec.CommandContext(ctx, c.path)
	command.Stdin = bytes.NewReader(input)
	output := &limitedBuffer{remaining: 1 << 20}
	command.Stdout = output
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return nil, &protocol.Error{Code: "core_unavailable"}
	}
	return output.Bytes(), nil
}

// decodeResponse reads a core decision without exposing the transport payload.
func decodeResponse(output []byte) (response, error) {
	var result response
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return response{}, &protocol.Error{Code: "core_unavailable"}
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return response{}, &protocol.Error{Code: "core_unavailable"}
	}
	count := 0
	if result.Valid != nil {
		count++
	}
	if result.Challenge != nil {
		count++
	}
	if result.Verification != nil {
		count++
	}
	if result.Error != nil {
		if count != 0 || result.Error.Code == "" {
			return response{}, &protocol.Error{Code: "core_unavailable"}
		}
		return response{}, result.Error
	}
	if count != 1 {
		return response{}, &protocol.Error{Code: "core_unavailable"}
	}
	return result, nil
}

type limitedBuffer struct {
	bytes.Buffer
	remaining int
}

// Write limits process output retained in memory.
func (b *limitedBuffer) Write(value []byte) (int, error) {
	if len(value) > b.remaining {
		return 0, io.ErrShortBuffer
	}
	b.remaining -= len(value)
	return b.Buffer.Write(value)
}
