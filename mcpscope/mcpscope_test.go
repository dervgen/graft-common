package mcpscope

import (
	"errors"
	"slices"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestCatalogInvariantsAndAll54ToolsMapped(t *testing.T) {
	cat := Catalog()
	if len(cat) != 19 {
		t.Fatalf("Catalog() len = %d, want 19", len(cat))
	}
	full := toolspec.CatalogWithCapabilityOptions(toolspec.CapabilityPolicy{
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
	for _, spec := range full {
		if !IsMappedStaticTool(spec.Name) {
			t.Errorf("core tool %q missing from staticToolScopes", spec.Name)
		}
	}
	for _, leg := range []string{"run_command", "ssh_exec", "colab_exec"} {
		if !IsMappedStaticTool(leg) {
			t.Errorf("legacy tool %q missing from staticToolScopes", leg)
		}
	}
	if _, ok := RequiredScopesForToolCall("unmapped_tool_xyz", nil, false); ok {
		t.Fatal("unknown tool must fail closed")
	}
}

func TestAgentScopePolicyDefaultAndIntersection(t *testing.T) {
	// Default (nil/empty) permits everything.
	if ok, _ := AgentAllowsToolCall(nil, "package_publish", nil); !ok {
		t.Fatal("nil AgentScopePolicy must permit all tools by default")
	}
	if ok, _ := AgentAllowsToolCall(&AgentScopePolicy{}, "ssh_run_task", nil); !ok {
		t.Fatal("empty AgentScopePolicy must permit all tools by default")
	}

	// Local allowlist restricts to workspace/vcs read only.
	localPol, err := NormalizeAgentScopePolicy(&AgentScopePolicy{
		AllowedScopes: []string{ScopeWorkspaceRead, ScopeVCSRead},
	})
	if err != nil {
		t.Fatalf("NormalizeAgentScopePolicy: %v", err)
	}
	if ok, _ := AgentAllowsToolCall(localPol, "read_file", nil); !ok {
		t.Fatal("read_file should be allowed")
	}
	if ok, _ := AgentAllowsToolCall(localPol, "sandbox_manage", map[string]any{"action": "status"}); !ok {
		t.Fatal("sandbox_manage(status) should be allowed under mcp:workspace:read")
	}
	if ok, miss := AgentAllowsToolCall(localPol, "sandbox_manage", map[string]any{"action": "cleanup"}); ok || miss != ScopeWorkspaceWrite {
		t.Fatalf("sandbox_manage(cleanup) = (%v, %q), want (false, %s)", ok, miss, ScopeWorkspaceWrite)
	}
	if ok, miss := AgentAllowsToolCall(localPol, "edit_file", nil); ok || miss != ScopeWorkspaceWrite {
		t.Fatalf("edit_file = (%v, %q), want (false, %s)", ok, miss, ScopeWorkspaceWrite)
	}

	// Cloud deny intersects monotonically with local allowlist.
	cloudPol, err := NormalizeAgentScopePolicy(&AgentScopePolicy{
		DeniedScopes: []string{ScopeVCSRead},
	})
	if err != nil {
		t.Fatalf("NormalizeAgentScopePolicy(cloud): %v", err)
	}
	eff := EvaluateEffectiveAgentScopes(cloudPol, localPol)
	if !eff.Has(ScopeWorkspaceRead) || eff.Has(ScopeVCSRead) || eff.Has(ScopeVCSWrite) {
		t.Fatalf("unexpected cloud∩local scopes: %v", eff.Sorted())
	}

	// Unknown scope fails closed.
	if _, err := NormalizeAgentScopePolicy(&AgentScopePolicy{AllowedScopes: []string{"mcp:fake:scope"}}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope, got %v", err)
	}
}

func TestOAuthParsingAndImplicationDenies(t *testing.T) {
	parsed, err := ParseOAuthScope("mcp:workspace:read mcp:vcs:write", false, false)
	if err != nil {
		t.Fatalf("ParseOAuthScope: %v", err)
	}
	if parsed.TokenMaxMode != workspace.ModeWrite {
		t.Fatalf("TokenMaxMode = %q, want write", parsed.TokenMaxMode)
	}
	if !parsed.ExpandedScopes.Has(ScopeVCSRead) || parsed.ExpandedScopes.Has(ScopeDevExec) {
		t.Fatalf("unexpected expanded scopes: %v", parsed.ExpandedScopes.Sorted())
	}
	denies := ExpandDenies([]string{ScopeVCSRead})
	for _, want := range []string{ScopeVCSRead, ScopeVCSWrite, ScopeDevRelease} {
		if !denies.Has(want) {
			t.Errorf("ExpandDenies(vcs:read) missing %q", want)
		}
	}
	if req, ok := RequiredScopesForToolCall("ssh_exec", nil, false); !ok || !slices.Contains(req, ScopeRemoteSSH) || !slices.Contains(req, ScopeLegacyExec) {
		t.Fatalf("ssh_exec scopes = (%v, %v)", req, ok)
	}
}

func TestDualModeToolMappingsParity(t *testing.T) {
	cases := []struct {
		tool     string
		args     map[string]any
		wantCall string
		wantList string
	}{
		// workspace_notes: default/get -> workspace:read; set/clear -> workspace:write
		{tool: "workspace_notes", args: nil, wantCall: ScopeWorkspaceRead, wantList: ScopeWorkspaceRead},
		{tool: "workspace_notes", args: map[string]any{"action": "get"}, wantCall: ScopeWorkspaceRead, wantList: ScopeWorkspaceRead},
		{tool: "workspace_notes", args: map[string]any{"action": "get", "append_finding": "mutating"}, wantCall: ScopeWorkspaceWrite, wantList: ScopeWorkspaceRead},
		{tool: "workspace_notes", args: map[string]any{"action": "get", "append_findings": []any{"m1", "m2"}}, wantCall: ScopeWorkspaceWrite, wantList: ScopeWorkspaceRead},
		{tool: "workspace_notes", args: map[string]any{"goal": "update-goal"}, wantCall: ScopeWorkspaceWrite, wantList: ScopeWorkspaceRead},
		{tool: "workspace_notes", args: map[string]any{"action": "set"}, wantCall: ScopeWorkspaceWrite, wantList: ScopeWorkspaceRead},
		{tool: "workspace_notes", args: map[string]any{"action": "clear"}, wantCall: ScopeWorkspaceWrite, wantList: ScopeWorkspaceRead},
		// github_actions: list_runs/get_run/get_job_logs -> vcs:read; rerun_failed/cancel_run/dispatch_workflow -> vcs:write
		{tool: "github_actions", args: map[string]any{"action": "list_runs"}, wantCall: ScopeVCSRead, wantList: ScopeVCSRead},
		{tool: "github_actions", args: map[string]any{"action": "get_run"}, wantCall: ScopeVCSRead, wantList: ScopeVCSRead},
		{tool: "github_actions", args: map[string]any{"action": "get_job_logs"}, wantCall: ScopeVCSRead, wantList: ScopeVCSRead},
		{tool: "github_actions", args: map[string]any{"action": "rerun_failed"}, wantCall: ScopeVCSWrite, wantList: ScopeVCSRead},
		{tool: "github_actions", args: map[string]any{"action": "dispatch_workflow"}, wantCall: ScopeVCSWrite, wantList: ScopeVCSRead},
		// fleet_manage: omitted/list/get/sync_status -> fleet:read; upsert/delete/import_manifest/sync -> fleet:write
		{tool: "fleet_manage", args: nil, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "fleet_manage", args: map[string]any{"action": "list"}, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "fleet_manage", args: map[string]any{"action": "get"}, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "fleet_manage", args: map[string]any{"action": "sync_status"}, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "fleet_manage", args: map[string]any{"action": "sync"}, wantCall: ScopeFleetWrite, wantList: ScopeFleetRead},
		{tool: "fleet_manage", args: map[string]any{"action": "upsert"}, wantCall: ScopeFleetWrite, wantList: ScopeFleetRead},
		// review_ledger: omitted/list/get/summary/next_batch/export -> fleet:read; create/update_repo/upsert_finding/delete_finding -> fleet:write
		{tool: "review_ledger", args: nil, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "review_ledger", args: map[string]any{"action": "next_batch"}, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "review_ledger", args: map[string]any{"action": "export"}, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "review_ledger", args: map[string]any{"action": "create"}, wantCall: ScopeFleetWrite, wantList: ScopeFleetRead},
		{tool: "review_ledger", args: map[string]any{"action": "upsert_finding"}, wantCall: ScopeFleetWrite, wantList: ScopeFleetRead},
		{tool: "review_ledger", args: map[string]any{"action": "batch_record"}, wantCall: ScopeFleetWrite, wantList: ScopeFleetRead},
		{tool: "fleet_inspect", args: map[string]any{"action": "review_next_batch"}, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "fleet_inspect", args: map[string]any{"action": "review_export"}, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		{tool: "fleet_inspect", args: map[string]any{"action": "fleet_list"}, wantCall: ScopeFleetRead, wantList: ScopeFleetRead},
		// agent_config_set_preset: preset omitted or dry_run omitted/true -> config:read; preset with dry_run=false -> config:write
		{tool: "agent_config_set_preset", args: nil, wantCall: ScopeConfigRead, wantList: ScopeConfigRead},
		{tool: "agent_config_set_preset", args: map[string]any{"preset": "strict"}, wantCall: ScopeConfigRead, wantList: ScopeConfigRead},
		{tool: "agent_config_set_preset", args: map[string]any{"preset": "strict", "dry_run": true}, wantCall: ScopeConfigRead, wantList: ScopeConfigRead},
		{tool: "agent_config_set_preset", args: map[string]any{"preset": "strict", "dry_run": false}, wantCall: ScopeConfigWrite, wantList: ScopeConfigRead},
	}

	for _, tc := range cases {
		gotList, ok := RequiredScopesForToolListing(tc.tool, false)
		if !ok || len(gotList) != 1 || gotList[0] != tc.wantList {
			t.Errorf("RequiredScopesForToolListing(%q) = (%v, %v), want [%s]", tc.tool, gotList, ok, tc.wantList)
		}
		gotCall, ok := RequiredScopesForToolCall(tc.tool, tc.args, false)
		if !ok || len(gotCall) != 1 || gotCall[0] != tc.wantCall {
			t.Errorf("RequiredScopesForToolCall(%q, %v) = (%v, %v), want [%s]", tc.tool, tc.args, gotCall, ok, tc.wantCall)
		}
	}
}
