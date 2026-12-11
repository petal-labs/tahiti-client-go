package lifecycle

import (
	"fmt"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/graph"
	"github.com/petal-labs/petalflow/hydrate"
	"github.com/petal-labs/petalflow/registry"
)

// Register adds the lifecycle node types to a PetalFlow registry as control
// nodes with IsTool false, so the Agent/Task validator rejects them as agent
// tools (AT-004) and no model can call them.
func Register(r *registry.Registry) {
	r.Register(registry.NodeTypeDef{
		Type:        AcquireType,
		Category:    "control",
		DisplayName: "Acquire Tahiti sandbox",
		Description: "Claims a sandbox for the run; released on every terminal path by the lifecycle Guard.",
		Ports: registry.PortSchema{
			Inputs:  []registry.PortDef{{Name: "input", Type: "any"}},
			Outputs: []registry.PortDef{{Name: "output", Type: "any"}},
		},
		ConfigSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"sandbox_id", "image"},
			"properties": map[string]any{
				"sandbox_id": map[string]any{"type": "string", "pattern": "^[a-z0-9_-]{1,64}$"},
				"image":      map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
				"scopes":     map[string]any{"type": "array", "maxItems": 32, "items": map[string]any{"type": "string"}},
			},
		},
		ConfigKeys: []string{"sandbox_id", "image", "scopes"},
		IsTool:     false,
	})
	r.Register(registry.NodeTypeDef{
		Type:        ReleaseType,
		Category:    "control",
		DisplayName: "Release Tahiti sandbox",
		Description: "Releases an acquire node's claim at this point in the graph.",
		Ports: registry.PortSchema{
			Inputs:  []registry.PortDef{{Name: "input", Type: "any"}},
			Outputs: []registry.PortDef{{Name: "output", Type: "any"}},
		},
		ConfigSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"acquire"},
			"properties": map[string]any{
				"acquire": map[string]any{"type": "string", "minLength": 1, "maxLength": 256},
			},
		},
		ConfigKeys: []string{"acquire"},
		IsTool:     false,
	})
}

// NodeFactory builds the lifecycle node types from a graph definition and
// passes every other type to next.
func NodeFactory(sandboxes Sandboxes, next hydrate.NodeFactory) hydrate.NodeFactory {
	return func(def graph.NodeDef) (core.Node, error) {
		switch def.Type {
		case AcquireType:
			config, err := ParseAcquireConfig(def.Config)
			if err != nil {
				return nil, fmt.Errorf("node %s: %w", def.ID, err)
			}
			return NewAcquireNode(def.ID, config, sandboxes), nil
		case ReleaseType:
			config, err := ParseReleaseConfig(def.Config)
			if err != nil {
				return nil, fmt.Errorf("node %s: %w", def.ID, err)
			}
			return NewReleaseNode(def.ID, config, sandboxes), nil
		}
		if next == nil {
			return nil, fmt.Errorf("node %s: unsupported type %q", def.ID, def.Type)
		}
		return next(def)
	}
}
