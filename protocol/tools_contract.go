package protocol

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
)

//go:embed tools.json
var embeddedToolsJSON []byte

var (
	toolContractOnce   sync.Once
	toolContractCached ToolContractFile
	toolContractErr    error
)

// ToolContractFile mirrors protocol/tools.json — the shared cross-repo SSOT for
// MCP tool names, risk tiers, and network classes.
type ToolContractFile struct {
	SchemaVersion string             `json:"schema_version"`
	ActiveTools   []ToolContractSpec `json:"active_tools"`
	// V2LifecycleBlueprint is retained with omitempty solely for Go API backward
	// compatibility; embedded protocol/tools.json no longer carries v2_lifecycle_blueprint.
	V2LifecycleBlueprint []V2ToolBlueprintEntry `json:"v2_lifecycle_blueprint,omitempty"`
}

// ToolContractSpec describes one currently active MCP tool across connector/agent/plugin.
type ToolContractSpec struct {
	TierBySandbox   map[string]string `json:"tier_by_sandbox,omitempty"`
	Category        string            `json:"category"`
	Scope           string            `json:"scope"`
	Name            string            `json:"name"`
	RequiredMode    string            `json:"required_mode"`
	DefaultTier     string            `json:"default_tier"`
	Title           string            `json:"title"`
	NetworkClass    string            `json:"network_class"`
	V2Target        string            `json:"v2_target,omitempty"`
	ReadOnly        bool              `json:"read_only"`
	Destructive     bool              `json:"destructive"`
	Idempotent      bool              `json:"idempotent"`
	OpenWorld       bool              `json:"open_world"`
	ConfirmRequired bool              `json:"confirm_required"`
}

// V2ToolBlueprintEntry describes a legacy v2 lifecycle blueprint entry.
// Retained for Go API backward compatibility; embedded protocol/tools.json no longer
// populates ToolContractFile.V2LifecycleBlueprint.
type V2ToolBlueprintEntry struct {
	TierBySandbox   map[string]string `json:"tier_by_sandbox,omitempty"`
	TierOverrides   map[string]string `json:"tier_overrides,omitempty"`
	Name            string            `json:"name"`
	Category        string            `json:"category"`
	RequiredMode    string            `json:"required_mode"`
	DefaultTier     string            `json:"default_tier"`
	NetworkClass    string            `json:"network_class"`
	Replaces        []string          `json:"replaces,omitempty"`
	ConfirmRequired bool              `json:"confirm_required"`
	OptIn           bool              `json:"opt_in,omitempty"`
}

func loadCachedToolContract() (ToolContractFile, error) {
	toolContractOnce.Do(func() {
		var f ToolContractFile
		if err := json.Unmarshal(embeddedToolsJSON, &f); err != nil {
			toolContractErr = fmt.Errorf("protocol: decode tools.json: %w", err)
			return
		}
		toolContractCached = f
	})
	if toolContractErr != nil {
		return ToolContractFile{}, toolContractErr
	}
	return toolContractCached, nil
}

func cloneToolContract(src ToolContractFile) ToolContractFile {
	out := ToolContractFile{
		SchemaVersion: src.SchemaVersion,
	}
	if src.ActiveTools != nil {
		out.ActiveTools = make([]ToolContractSpec, len(src.ActiveTools))
		for i, t := range src.ActiveTools {
			t.TierBySandbox = maps.Clone(t.TierBySandbox)
			out.ActiveTools[i] = t
		}
	}
	if src.V2LifecycleBlueprint != nil {
		out.V2LifecycleBlueprint = make([]V2ToolBlueprintEntry, len(src.V2LifecycleBlueprint))
		for i, v := range src.V2LifecycleBlueprint {
			v.TierBySandbox = maps.Clone(v.TierBySandbox)
			v.TierOverrides = maps.Clone(v.TierOverrides)
			v.Replaces = slices.Clone(v.Replaces)
			out.V2LifecycleBlueprint[i] = v
		}
	}
	return out
}

// LoadToolContract returns a defensive deep copy of the cached embedded protocol/tools.json SSOT.
func LoadToolContract() (ToolContractFile, error) {
	cached, err := loadCachedToolContract()
	if err != nil {
		return ToolContractFile{}, err
	}
	return cloneToolContract(cached), nil
}

// EffectiveRiskTier computes the conservative risk tier ("A", "B", or "C") for a tool
// executing on an agent with sandbox tier st.
func (s ToolContractSpec) EffectiveRiskTier(st SandboxTier) string {
	tier := s.DefaultTier
	if mapped, ok := s.TierBySandbox[string(st)]; ok && mapped != "" {
		tier = mapped
	}
	if tier != "A" && tier != "B" && tier != "C" {
		return "C"
	}
	return tier
}

// ValidateToolContract checks internal consistency of tools.json.
func ValidateToolContract(f ToolContractFile) error {
	if f.SchemaVersion == "" {
		return fmt.Errorf("tools.json: empty schema_version")
	}
	validTiers := []string{"A", "B", "C"}
	validModes := []string{"read", "write", "exec"}
	seen := make(map[string]bool, len(f.ActiveTools))
	for _, t := range f.ActiveTools {
		if t.Name == "" || t.Title == "" {
			return fmt.Errorf("tools.json: tool missing name or title: %+v", t)
		}
		if seen[t.Name] {
			return fmt.Errorf("tools.json: duplicate active tool %q", t.Name)
		}
		seen[t.Name] = true
		if t.Scope != "agent" && t.Scope != "connector" {
			return fmt.Errorf("tools.json: tool %q invalid scope %q", t.Name, t.Scope)
		}
		if !slices.Contains(validModes, t.RequiredMode) {
			return fmt.Errorf("tools.json: tool %q invalid required_mode %q", t.Name, t.RequiredMode)
		}
		if !slices.Contains(validTiers, t.DefaultTier) {
			return fmt.Errorf("tools.json: tool %q invalid default_tier %q", t.Name, t.DefaultTier)
		}
		for sb, risk := range t.TierBySandbox {
			if !SandboxTier(sb).Valid() {
				return fmt.Errorf("tools.json: tool %q unknown sandbox tier %q", t.Name, sb)
			}
			if !slices.Contains(validTiers, risk) {
				return fmt.Errorf("tools.json: tool %q invalid sandbox risk tier %q for %q", t.Name, risk, sb)
			}
		}
		if t.DefaultTier == "C" && !t.ConfirmRequired {
			return fmt.Errorf("tools.json: Tier C tool %q must set confirm_required=true", t.Name)
		}
	}
	if len(f.V2LifecycleBlueprint) > 0 {
		seenV2 := make(map[string]bool, len(f.V2LifecycleBlueprint))
		for _, v := range f.V2LifecycleBlueprint {
			if v.Name == "" {
				return fmt.Errorf("tools.json: v2 blueprint entry missing name")
			}
			if seenV2[v.Name] {
				return fmt.Errorf("tools.json: duplicate v2 blueprint entry %q", v.Name)
			}
			seenV2[v.Name] = true
			if !slices.Contains(validModes, v.RequiredMode) || !slices.Contains(validTiers, v.DefaultTier) {
				return fmt.Errorf("tools.json: v2 tool %q invalid mode/tier (%s/%s)", v.Name, v.RequiredMode, v.DefaultTier)
			}
			if v.DefaultTier == "C" && !v.ConfirmRequired {
				return fmt.Errorf("tools.json: v2 Tier C tool %q must set confirm_required=true", v.Name)
			}
		}
	}
	return nil
}
