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
