package policy

import (
	"context"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"testing"
)

type settingsCore struct {
	protocol.Core
	failure error
}

func (c settingsCore) ValidateSettings(context.Context, string, protocol.Policy, uint64) error {
	return c.failure
}

func TestCatalogSelectsOnlyConfiguredAction(t *testing.T) {
	definition := Definition{ID: "transfer", ActionKind: "bank.transfer", TTLSeconds: 60}
	catalog, err := New(context.Background(), settingsCore{}, "bank.example", []Definition{definition})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := catalog.Resolve("transfer", "bank.transfer"); err != nil || got.ID != definition.ID {
		t.Fatal(err)
	}
	if _, err := catalog.Resolve("transfer", "password.change"); err == nil {
		t.Fatal("wrong action accepted")
	}
	if _, err := catalog.Resolve("missing", "bank.transfer"); err == nil {
		t.Fatal("missing policy accepted")
	}
	if _, err := New(context.Background(), settingsCore{}, "bank.example", []Definition{definition, definition}); err == nil {
		t.Fatal("duplicate policies accepted")
	}
	weaker := definition
	weaker.ID = "weaker-transfer"
	if _, err := New(context.Background(), settingsCore{}, "bank.example", []Definition{definition, weaker}); err == nil {
		t.Fatal("multiple selectable policies for one action accepted")
	}
}

func TestCatalogPropagatesCoreConfigurationFailure(t *testing.T) {
	core := settingsCore{failure: &protocol.Error{Code: "invalid_policy"}}
	if _, err := New(context.Background(), core, "bank.example", []Definition{{ID: "transfer", ActionKind: "bank.transfer"}}); err == nil {
		t.Fatal("invalid core settings accepted")
	}
}
