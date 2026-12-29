package toolspec

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/workspace"
)

func TestCatalogWithCapabilityOptionsInvariants(t *testing.T) {
	tTrue := true
	allPolicies := []CapabilityPolicy{
		{},
		{AllowMCPFork: true},
		{AllowMCPGitHub: true, AllowMCPGitHubRead: &tTrue, AllowMCPGitHubWrite: &tTrue},
		{AllowMCPFork: true, AllowMCPGitHub: true, AllowMCPInitEnv: true, AllowMCPSSH: true, AllowMCPColab: true, AllowMCPFleet: true},
	}
	for idx, pol := range allPolicies {
		specs := CatalogWithCapabilityOptions(pol)
		seen := make(map[string]bool, len(specs))
		for _, spec := range specs {
			if strings.TrimSpace(spec.Name) == "" {
				t.Fatalf("policy[%d]: empty tool name", idx)
			}
			if seen[spec.Name] {
				t.Fatalf("policy[%d]: duplicate tool %q", idx, spec.Name)
			}
			seen[spec.Name] = true
			if strings.TrimSpace(spec.Annotations.Title) == "" || strings.TrimSpace(spec.Description) == "" {
				t.Fatalf("policy[%d]: tool %q missing title or description", idx, spec.Name)
			}
			if !spec.RequiredMode.Valid() {
				t.Fatalf("policy[%d]: tool %q has invalid RequiredMode %q", idx, spec.Name, spec.RequiredMode)
			}
		}
		if len(FilterByMode(specs, workspace.ModeRead)) > len(FilterByMode(specs, workspace.ModeWrite)) {
			t.Fatalf("policy[%d]: read-mode tools exceeded write-mode tools", idx)
		}
		if len(FilterByMode(specs, workspace.ModeWrite)) > len(FilterByMode(specs, workspace.ModeExec)) {
			t.Fatalf("policy[%d]: write-mode tools exceeded exec-mode tools", idx)
		}
	}
}

func TestFindSpecMissingReturnsFalse(t *testing.T) {
	if _, ok := FindSpec(DefaultCatalog(), "nonexistent_tool"); ok {
		t.Fatal("expected FindSpec to return false for unknown tool")
	}
}

func TestRFC0030ActionsAndTop16OutputSchemas(t *testing.T) {
	full := CatalogWithCapabilityOptions(CapabilityPolicy{
		AllowMCPFork:    true,
		AllowMCPGitHub:  true,
		AllowMCPInitEnv: true,
		AllowMCPSSH:     true,
		AllowMCPColab:   true,
		AllowMCPFleet:   true,
	})
	if len(full) != 54 {
		t.Fatalf("full catalog len = %d, want 54", len(full))
	}

	// TC-CMN-01: verify list_actions and run_action contract registrations.
	listSpec, ok := FindSpec(full, "list_actions")
	if !ok {
		t.Fatal("missing list_actions in catalog")
	}
	if listSpec.RequiredMode != workspace.ModeRead {
		t.Fatalf("list_actions RequiredMode = %q, want read", listSpec.RequiredMode)
	}
	if listSpec.Annotations.ReadOnlyHint == nil || !*listSpec.Annotations.ReadOnlyHint {
		t.Fatalf("list_actions must set ReadOnlyHint=true")
	}
	if listSpec.Annotations.DestructiveHint == nil || *listSpec.Annotations.DestructiveHint {
		t.Fatalf("list_actions must set DestructiveHint=false")
	}
	if !IsStrictReadOnlyByName("list_actions") {
		t.Fatalf("IsStrictReadOnlyByName(list_actions) = false, want true")
	}

	runSpec, ok := FindSpec(full, "run_action")
	if !ok {
		t.Fatal("missing run_action in catalog")
	}
	if runSpec.RequiredMode != workspace.ModeExec {
		t.Fatalf("run_action RequiredMode = %q, want exec", runSpec.RequiredMode)
	}
	if runSpec.Annotations.ReadOnlyHint == nil || *runSpec.Annotations.ReadOnlyHint {
		t.Fatalf("run_action must set ReadOnlyHint=false")
	}
	if runSpec.Annotations.DestructiveHint == nil || !*runSpec.Annotations.DestructiveHint {
		t.Fatalf("run_action must set DestructiveHint=true")
	}
	if IsStrictReadOnlyByName("run_action") {
		t.Fatalf("IsStrictReadOnlyByName(run_action) = true, want false")
	}

	// Verify Top-16 high-frequency tools carry valid JSON Schema OutputSchema definitions.
	top16 := TopOutputSchemaTools()
	if len(top16) != 16 {
		t.Fatalf("TopOutputSchemaTools len = %d, want 16", len(top16))
	}
	for _, name := range top16 {
		spec, found := FindSpec(full, name)
		if !found {
			t.Fatalf("Top-16 tool %q missing from full catalog", name)
		}
		if len(spec.OutputSchema) == 0 {
			t.Fatalf("Top-16 tool %q missing OutputSchema", name)
		}
		if gotType, _ := spec.OutputSchema["type"].(string); gotType != "object" {
			t.Fatalf("tool %q OutputSchema.type = %q, want object", name, gotType)
		}
		props, ok := spec.OutputSchema["properties"].(map[string]any)
		if !ok || len(props) == 0 {
			t.Fatalf("tool %q OutputSchema.properties missing or empty", name)
		}
		for propName, propVal := range props {
			pm, ok := propVal.(map[string]any)
			if !ok {
				t.Fatalf("tool %q OutputSchema.properties[%q] must be an object", name, propName)
			}
			pt, _ := pm["type"].(string)
			switch pt {
			case "string", "integer", "number", "boolean", "array", "object":
			default:
				t.Fatalf("tool %q OutputSchema.properties[%q] invalid JSON Schema type %q", name, propName, pt)
			}
		}
		if reqRaw, hasReq := spec.OutputSchema["required"]; hasReq {
			reqList, ok := reqRaw.([]string)
			if !ok {
				t.Fatalf("tool %q OutputSchema.required must be []string", name)
			}
			for _, reqField := range reqList {
				if _, exists := props[reqField]; !exists {
					t.Fatalf("tool %q OutputSchema.required references unknown property %q", name, reqField)
				}
			}
		}
		// Verify JSON round-trip emits "output_schema".
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatalf("marshal ToolSpec %q: %v", name, err)
		}
		var wire map[string]any
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatalf("unmarshal ToolSpec %q: %v", name, err)
		}
		if _, ok := wire["output_schema"].(map[string]any); !ok {
			t.Fatalf("tool %q marshaled JSON missing output_schema key", name)
		}
	}

	// Tools without OutputSchema must omit "output_schema" on wire.
	other, ok := FindSpec(full, "workspace_notes")
	if !ok {
		t.Fatal("missing workspace_notes")
	}
	rawOther, err := json.Marshal(other)
	if err != nil {
		t.Fatalf("marshal workspace_notes: %v", err)
	}
	var wireOther map[string]any
	if err := json.Unmarshal(rawOther, &wireOther); err != nil {
		t.Fatalf("unmarshal workspace_notes: %v", err)
	}
	if _, exists := wireOther["output_schema"]; exists {
		t.Fatalf("expected output_schema omitted when unset, got %v", wireOther["output_schema"])
	}
}

func TestRFC0041WorktreeBaseResolutionContract(t *testing.T) {
	full := CatalogWithCapabilityOptions(CapabilityPolicy{
		AllowMCPFork:    true,
		AllowMCPGitHub:  true,
		AllowMCPInitEnv: true,
		AllowMCPSSH:     true,
		AllowMCPColab:   true,
		AllowMCPFleet:   true,
	})
	if len(full) != 54 {
		t.Fatalf("RFC-0041 must keep 54-tool budget intact, got %d", len(full))
	}
	for _, name := range []string{"fork_workspace", "create_workdir", "add_worktree"} {
		spec, ok := FindSpec(full, name)
		if !ok {
			t.Fatalf("missing tool %q", name)
		}
		if !strings.Contains(spec.Description, "remote-aligned") || !strings.Contains(spec.Description, "fetch=false") {
			t.Fatalf("tool %q description must document offline remote-aligned default base (RFC-0041), got %q", name, spec.Description)
		}
	}
	addWT, ok := FindSpec(full, "add_worktree")
	if !ok {
		t.Fatal("missing add_worktree")
	}
	props, _ := addWT.OutputSchema["properties"].(map[string]any)
	for _, field := range []string{"base_ref", "base_ref_source", "base_ref_note"} {
		if _, exists := props[field]; !exists {
			t.Fatalf("add_worktree OutputSchema missing RFC-0041 field %q", field)
		}
	}
}
