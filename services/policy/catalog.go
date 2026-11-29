// Package policy owns server-selected authorization configurations.
package policy

import (
	"context"
	"github.com/JamesOlaitan/epidermis/services/protocol"
)

type Definition struct {
	ID         string          `json:"id"`
	ActionKind string          `json:"action_kind"`
	TTLSeconds uint64          `json:"ttl_seconds"`
	Approval   protocol.Policy `json:"approval"`
}

type Catalog struct{ definitions map[string]Definition }

// New validates the configured policy catalog.
func New(ctx context.Context, core protocol.Core, audience string, definitions []Definition) (*Catalog, error) {
	catalog := &Catalog{definitions: make(map[string]Definition)}
	if len(definitions) == 0 {
		return nil, &protocol.Error{Code: "invalid_settings"}
	}
	for _, definition := range definitions {
		if err := catalog.addDefinition(ctx, core, audience, definition); err != nil {
			return nil, err
		}
	}
	return catalog, nil
}

// addDefinition inserts one validated policy into the catalog.
func (c *Catalog) addDefinition(ctx context.Context, core protocol.Core, audience string, definition Definition) error {
	if err := c.checkDefinition(definition); err != nil {
		return err
	}
	if err := protocol.CheckJSONSize(definition.Approval, protocol.MaxJSONBytes); err != nil {
		return &protocol.Error{Code: "invalid_settings"}
	}
	if err := core.ValidateSettings(ctx, audience, definition.Approval, definition.TTLSeconds); err != nil {
		return err
	}
	c.definitions[definition.ID] = definition
	return nil
}

// checkDefinition prevents ambiguous policy selection for one action kind.
func (c *Catalog) checkDefinition(definition Definition) error {
	if definition.ID == "" || definition.ActionKind == "" {
		return &protocol.Error{Code: "invalid_settings"}
	}
	if _, exists := c.definitions[definition.ID]; exists {
		return &protocol.Error{Code: "invalid_settings"}
	}
	for _, existing := range c.definitions {
		if existing.ActionKind == definition.ActionKind {
			return &protocol.Error{Code: "ambiguous_action_policy"}
		}
	}
	return nil
}

// Resolve selects a policy for the requested action kind.
func (c *Catalog) Resolve(id, actionKind string) (Definition, error) {
	definition, exists := c.definitions[id]
	if !exists {
		return Definition{}, &protocol.Error{Code: "unknown_policy"}
	}
	if definition.ActionKind != actionKind {
		return Definition{}, &protocol.Error{Code: "action_not_allowed"}
	}
	return definition, nil
}
