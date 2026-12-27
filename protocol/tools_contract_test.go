package protocol

import (
	"testing"

	"github.com/dervgen/graft-common/toolspec"
)

func TestToolsContractValidAndInvariants(t *testing.T) {
	c, err := LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	if err := ValidateToolContract(c); err != nil {
		t.Fatalf("ValidateToolContract: %v", err)
	}
	if c.SchemaVersion != ProtocolVersion {
		t.Fatalf("schema_version mismatch: got %q want %q", c.SchemaVersion, ProtocolVersion)
	}

	var agentCount, connectorCount int
	seen := make(map[string]ToolContractSpec, len(c.ActiveTools))
	for _, tool := range c.ActiveTools {
		switch tool.Scope {
		case "agent":
			agentCount++
		case "connector":
			connectorCount++
		}
		seen[tool.Name] = tool
	}
	if agentCount != 54 || connectorCount != 2 {
		t.Fatalf("unexpected active tool counts: agent=%d connector=%d (want 54/2)", agentCount, connectorCount)
	}
	for _, legacy := range []string{"run_command", "ssh_exec", "colab_exec"} {
		if _, exists := seen[legacy]; exists {
			t.Fatalf("deprecated tool %q must not appear in default active_tools", legacy)
		}
	}
	for _, required := range []string{
		"sandbox_manage", "inspect_file", "run_tests", "run_check", "format_code", "build_project",
		"run_recipe", "manage_deps", "run_custom", "task_status", "task_cancel",
		"ssh_run_task", "colab_run_task", "list_actions", "run_action",
	} {
		if _, ok := seen[required]; !ok {
			t.Fatalf("missing semantic tool %q in tools.json", required)
		}
	}
	if got := seen["list_actions"]; got.RequiredMode != "read" || got.DefaultTier != "A" || !got.ReadOnly || got.Destructive || !got.Idempotent {
		t.Errorf("list_actions contract mismatch: %+v", got)
	}
	if got := seen["run_action"]; got.RequiredMode != "exec" || got.DefaultTier != "B" || got.ReadOnly || !got.Destructive || got.Idempotent {
		t.Errorf("run_action contract mismatch: %+v", got)
	}
	if !IsIdempotentTool("list_actions") {
		t.Errorf("list_actions must be classified as idempotent")
	}
	if IsIdempotentTool("run_action") {
		t.Errorf("run_action must not be classified as idempotent")
	}

	// TC-CMN-04: verify 1:1 parity between protocol/tools.json agent tools and toolspec full catalog.
	fullSpecs := toolspec.CatalogWithCapabilityOptions(toolspec.CapabilityPolicy{
		AllowMCPFork:    true,
		AllowMCPGitHub:  true,
		AllowMCPInitEnv: true,
		AllowMCPSSH:     true,
		AllowMCPColab:   true,
		AllowMCPFleet:   true,
	})
	if len(fullSpecs) != agentCount {
		t.Fatalf("toolspec catalog len (%d) != tools.json agent count (%d)", len(fullSpecs), agentCount)
	}
	specNames := make(map[string]toolspec.ToolSpec, len(fullSpecs))
	for _, sp := range fullSpecs {
		specNames[sp.Name] = sp
		ct, ok := seen[sp.Name]
		if !ok || ct.Scope != "agent" {
			t.Fatalf("toolspec tool %q missing from protocol/tools.json with scope=agent", sp.Name)
		}
		if ct.RequiredMode != string(sp.RequiredMode) {
			t.Errorf("tool %q mode drift: tools.json=%q toolspec=%q", sp.Name, ct.RequiredMode, sp.RequiredMode)
		}
		if ct.Title != sp.Annotations.Title {
			t.Errorf("tool %q title drift: tools.json=%q toolspec=%q", sp.Name, ct.Title, sp.Annotations.Title)
		}
	}
	for _, ct := range c.ActiveTools {
		if ct.Scope == "agent" {
			if _, ok := specNames[ct.Name]; !ok {
				t.Errorf("tools.json agent tool %q missing from toolspec catalog", ct.Name)
			}
		}
	}
	if got := seen["github_merge_pr"].EffectiveRiskTier(SandboxLinuxBwrap); got != "C" {
		t.Errorf("github_merge_pr risk tier = %q, want C", got)
	}
	if got := seen["colab_apply"].EffectiveRiskTier(SandboxLinuxBwrap); got != "C" {
		t.Errorf("colab_apply risk tier = %q, want C", got)
	}

	// Ensure irreversible v2 tools remain separate Tier C entries with confirm_required=true.
	mustBeC := map[string]bool{"pr_merge": false, "release_publish": false}
	for _, v := range c.V2LifecycleBlueprint {
		if _, ok := mustBeC[v.Name]; ok {
			if v.DefaultTier != "C" || !v.ConfirmRequired {
				t.Errorf("v2 tool %q must be Tier C with confirm_required=true, got tier=%s confirm=%v", v.Name, v.DefaultTier, v.ConfirmRequired)
			}
			mustBeC[v.Name] = true
		}
	}
	for name, seen := range mustBeC {
		if !seen {
			t.Errorf("v2 blueprint missing irreversible tool %q", name)
		}
	}
}
