package toolspec

import (
	"slices"
	"testing"
)

func TestRFC0039ZeroToolBloatAndBatchContracts(t *testing.T) {
	full := CatalogWithCapabilityOptions(CapabilityPolicy{
		AllowMCPFork:    true,
		AllowMCPGitHub:  true,
		AllowMCPInitEnv: true,
		AllowMCPSSH:     true,
		AllowMCPColab:   true,
		AllowMCPFleet:   true,
	})
	if len(full) != 54 {
		t.Fatalf("FullCatalog len = %d, want 54 (zero tool bloat)", len(full))
	}

	byName := make(map[string]ToolSpec, len(full))
	for _, spec := range full {
		byName[spec.Name] = spec
	}

	// 1. fleet_inspect must stay ReadOnlyHint=true and expose consolidated fleet & review read actions.
	fi := byName["fleet_inspect"]
	if fi.Annotations.ReadOnlyHint == nil || !*fi.Annotations.ReadOnlyHint {
		t.Fatalf("fleet_inspect must keep ReadOnlyHint=true")
	}
	fiActions := schemaActionEnum(t, fi)
	for _, want := range []string{"overview", "search", "read_batch", "diff_since", "fleet_list", "fleet_get", "sync_status", "review_list", "review_get", "review_summary", "review_next_batch", "review_export"} {
		if !slices.Contains(fiActions, want) {
			t.Errorf("fleet_inspect missing read-only action %q (got %v)", want, fiActions)
		}
	}

	// 2. review_ledger must expose action='batch_record' and batch payload properties.
	rl := byName["review_ledger"]
	rlActions := schemaActionEnum(t, rl)
	if !slices.Contains(rlActions, "batch_record") {
		t.Errorf("review_ledger missing batch_record action (got %v)", rlActions)
	}
	rlProps := schemaProperties(t, rl)
	for _, prop := range []string{"findings", "repo_updates", "delete_finding_ids"} {
		if _, ok := rlProps[prop]; !ok {
			t.Errorf("review_ledger missing batch property %q", prop)
		}
	}

	// 3. git_inspect must stay ReadOnlyHint=true and expose branch_list & stash_list.
	gi := byName["git_inspect"]
	if gi.Annotations.ReadOnlyHint == nil || !*gi.Annotations.ReadOnlyHint {
		t.Fatalf("git_inspect must keep ReadOnlyHint=true")
	}
	giActions := schemaActionEnum(t, gi)
	for _, want := range []string{"branch_list", "stash_list"} {
		if !slices.Contains(giActions, want) {
			t.Errorf("git_inspect missing read-only action %q", want)
		}
	}

	// 4. git_manage must expose compound commit parameters.
	gmProps := schemaProperties(t, byName["git_manage"])
	for _, prop := range []string{"create_branch", "stage_paths", "stage_all"} {
		if _, ok := gmProps[prop]; !ok {
			t.Errorf("git_manage missing compound commit property %q", prop)
		}
	}

	// 5. workspace_notes must expose append_findings.
	wnProps := schemaProperties(t, byName["workspace_notes"])
	if _, ok := wnProps["append_findings"]; !ok {
		t.Errorf("workspace_notes missing append_findings property")
	}

	// 6. list_workspaces must stay ReadOnlyHint=true and expose include_sandbox_status & include_limits.
	lw := byName["list_workspaces"]
	if lw.Annotations.ReadOnlyHint == nil || !*lw.Annotations.ReadOnlyHint {
		t.Fatalf("list_workspaces must keep ReadOnlyHint=true")
	}
	lwProps := schemaProperties(t, lw)
	for _, prop := range []string{"include_sandbox_status", "include_limits"} {
		if _, ok := lwProps[prop]; !ok {
			t.Errorf("list_workspaces missing property %q", prop)
		}
	}
}

func schemaProperties(t *testing.T, spec ToolSpec) map[string]any {
	t.Helper()
	props, ok := spec.InputSchema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("%s missing properties", spec.Name)
	}
	return props
}

func schemaActionEnum(t *testing.T, spec ToolSpec) []string {
	t.Helper()
	props := schemaProperties(t, spec)
	act, ok := props["action"].(map[string]any)
	if !ok {
		t.Fatalf("%s missing action property", spec.Name)
	}
	enumVal, ok := act["enum"].([]string)
	if !ok {
		t.Fatalf("%s action.enum has unexpected type %T", spec.Name, act["enum"])
	}
	return enumVal
}
