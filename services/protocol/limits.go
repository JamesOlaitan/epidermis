package protocol

import (
	_ "embed"
	"encoding/json"
	"strconv"
	"strings"
)

// MaxJSONBytes bounds each external body, registry snapshot, and configured policy.
const MaxJSONBytes = 1 << 20

// The Rust reader embeds this same file; transport limits cannot drift by language.
//
//go:embed bridge_request_limit.txt
var bridgeRequestLimitText string

// BridgeRequestLimit reserves room for proofs plus server-owned verification context.
func BridgeRequestLimit() int {
	limit, err := strconv.Atoi(strings.TrimSpace(bridgeRequestLimitText))
	if err != nil {
		panic("invalid embedded bridge request limit")
	}
	return limit
}

// CheckJSONSize bounds the serialized representation sent across service boundaries.
func CheckJSONSize(value any, limit int) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(encoded) > limit {
		return &Error{Code: "request_too_large"}
	}
	return nil
}
