package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFieldRequiresExactlyTwoStrings(t *testing.T) {
	for _, test := range []struct {
		input string
		valid bool
	}{
		{`["amount","2500000000"]`, true}, {`["amount"]`, false},
		{`["amount","2500000000","hidden"]`, false}, {`["amount",123]`, false},
	} {
		var field Field
		if got := json.Unmarshal([]byte(test.input), &field) == nil; got != test.valid {
			t.Fatalf("%s: valid=%v", test.input, got)
		}
	}
}

func TestJSONSizeBoundaryAndBridgeHeadroom(t *testing.T) {
	value := "ab"
	if err := CheckJSONSize(value, 4); err != nil {
		t.Fatal(err)
	}
	if err := CheckJSONSize(value, 3); err == nil {
		t.Fatal("oversized JSON accepted")
	}
	if err := CheckJSONSize(strings.Repeat("<", 200000), MaxJSONBytes); err == nil {
		t.Fatal("JSON escaping bypassed the size budget")
	}
	// Proofs, saved action, policy, and registry each have a 1 MiB budget.
	if BridgeRequestLimit() < 4*MaxJSONBytes+1024 {
		t.Fatal("bridge cannot fit admitted context plus its envelope")
	}
}
