package registry

import (
	"fmt"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"strings"
	"testing"
)

func TestSnapshotValidityBoundary(t *testing.T) {
	snapshot := Snapshot{ValidUntil: 200, Issuers: []protocol.Issuer{}, Revoked: []string{}}
	if err := snapshot.Validate(199); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(200); err == nil {
		t.Fatal("snapshot accepted at expiry")
	}
	snapshot.Issuers = []protocol.Issuer{{ID: "employer", PublicKey: "ff"}, {ID: "employer", PublicKey: "ff"}}
	if err := snapshot.Validate(199); err == nil {
		t.Fatal("duplicate issuer accepted")
	}
}

func TestCredentialIDTransport(t *testing.T) {
	for _, test := range []struct {
		id    string
		valid bool
	}{
		{strings.Repeat("ab", 32), true}, {strings.Repeat("ab", 31), false},
		{strings.Repeat("AB", 32), false}, {strings.Repeat("zz", 32), false},
	} {
		if got := ValidateCredentialID(test.id) == nil; got != test.valid {
			t.Fatalf("valid=%v, want %v", got, test.valid)
		}
	}
}

func TestAllowedClaimsMustBeAnExplicitWellFormedList(t *testing.T) {
	for _, test := range []struct {
		name  string
		kinds []string
		valid bool
	}{
		{"omitted", nil, false},
		{"empty", []string{}, true},
		{"one_claim", []string{"role"}, true},
		{"empty_claim", []string{""}, false},
		{"duplicate", []string{"role", "role"}, false},
		{"max_length", []string{strings.Repeat("a", 128)}, true},
		{"too_long", []string{strings.Repeat("a", 129)}, false},
	} {
		for _, active := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/active=%v", test.name, active), func(t *testing.T) {
				snapshot := Snapshot{
					ValidUntil: 200,
					Issuers:    []protocol.Issuer{{ID: "employer", PublicKey: "ff", AllowedClaimKinds: test.kinds, Active: active}},
					Revoked:    []string{},
				}
				if got := snapshot.Validate(100) == nil; got != test.valid {
					t.Fatalf("valid=%v", got)
				}
			})
		}
	}
}
