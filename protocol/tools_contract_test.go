package protocol

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestToolsJSONSingleEmbedDirective(t *testing.T) {
	// GC-QUAL-02: protocol/tools.json must be embedded only once across package protocol.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir protocol: %v", err)
	}
	var matches []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Clean(e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.TrimSpace(line) == "//go:embed tools.json" {
				matches = append(matches, e.Name())
			}
		}
	}
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 //go:embed tools.json directive in package protocol, found %d: %v", len(matches), matches)
	}
}

func TestLoadToolContractDefensiveCopyAndRace(t *testing.T) {
	// GC-QUAL-02: LoadToolContract must cache parsed tools.json via sync.Once and return
	// an isolated deep copy so caller mutations never corrupt cached state or race.
	orig, err := LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	if len(orig.ActiveTools) == 0 || len(orig.V2LifecycleBlueprint) == 0 {
		t.Fatalf("expected non-empty active_tools and v2_lifecycle_blueprint")
	}
	origFirstActive := orig.ActiveTools[0].Name
	origActiveLen := len(orig.ActiveTools)
	origV2Len := len(orig.V2LifecycleBlueprint)

	v2SandboxIdx, v2OverrideIdx, v2ReplacesIdx := -1, -1, -1
	var origSandboxKey, origSandboxVal string
	var origOverrideKey, origOverrideVal string
	var origReplaceFirst string
	for i, v := range orig.V2LifecycleBlueprint {
		if v2SandboxIdx < 0 && len(v.TierBySandbox) > 0 {
			v2SandboxIdx = i
			for k, val := range v.TierBySandbox {
				origSandboxKey, origSandboxVal = k, val
				break
			}
		}
		if v2OverrideIdx < 0 && len(v.TierOverrides) > 0 {
			v2OverrideIdx = i
			for k, val := range v.TierOverrides {
				origOverrideKey, origOverrideVal = k, val
				break
			}
		}
		if v2ReplacesIdx < 0 && len(v.Replaces) > 0 {
			v2ReplacesIdx = i
			origReplaceFirst = v.Replaces[0]
		}
	}
	if v2SandboxIdx < 0 || v2OverrideIdx < 0 || v2ReplacesIdx < 0 {
		t.Fatalf("expected populated v2 blueprint map/slice fixtures (sandbox=%d override=%d replaces=%d)", v2SandboxIdx, v2OverrideIdx, v2ReplacesIdx)
	}

	// Mutate every top-level and nested slice/map on the returned copy.
	orig.SchemaVersion = "mutated"
	orig.ActiveTools[0].Name = "mutated_tool"
	orig.ActiveTools[0].TierBySandbox = map[string]string{"linux_bwrap": "Z"}
	orig.ActiveTools = orig.ActiveTools[:1]
	orig.V2LifecycleBlueprint[v2SandboxIdx].TierBySandbox[origSandboxKey] = "Z"
	orig.V2LifecycleBlueprint[v2SandboxIdx].TierBySandbox["injected"] = "Z"
	orig.V2LifecycleBlueprint[v2OverrideIdx].TierOverrides[origOverrideKey] = "Z"
	orig.V2LifecycleBlueprint[v2OverrideIdx].TierOverrides["injected"] = "Z"
	orig.V2LifecycleBlueprint[v2ReplacesIdx].Replaces[0] = "mutated_replace"
	orig.V2LifecycleBlueprint = orig.V2LifecycleBlueprint[:1]

	// Reload and confirm cached contract is completely untouched.
	fresh, err := LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract after mutation: %v", err)
	}
	if fresh.SchemaVersion != ProtocolVersion {
		t.Fatalf("cached schema_version mutated: got %q want %q", fresh.SchemaVersion, ProtocolVersion)
	}
	if len(fresh.ActiveTools) != origActiveLen || fresh.ActiveTools[0].Name != origFirstActive {
		t.Fatalf("cached ActiveTools mutated: len=%d first=%q", len(fresh.ActiveTools), fresh.ActiveTools[0].Name)
	}
	if len(fresh.V2LifecycleBlueprint) != origV2Len {
		t.Fatalf("cached V2LifecycleBlueprint len mutated: got %d want %d", len(fresh.V2LifecycleBlueprint), origV2Len)
	}
	if got := fresh.V2LifecycleBlueprint[v2SandboxIdx].TierBySandbox[origSandboxKey]; got != origSandboxVal {
		t.Fatalf("cached TierBySandbox mutated: got %q want %q", got, origSandboxVal)
	}
	if _, injected := fresh.V2LifecycleBlueprint[v2SandboxIdx].TierBySandbox["injected"]; injected {
		t.Fatalf("cached TierBySandbox leaked injected key")
	}
	if got := fresh.V2LifecycleBlueprint[v2OverrideIdx].TierOverrides[origOverrideKey]; got != origOverrideVal {
		t.Fatalf("cached TierOverrides mutated: got %q want %q", got, origOverrideVal)
	}
	if _, injected := fresh.V2LifecycleBlueprint[v2OverrideIdx].TierOverrides["injected"]; injected {
		t.Fatalf("cached TierOverrides leaked injected key")
	}
	if got := fresh.V2LifecycleBlueprint[v2ReplacesIdx].Replaces[0]; got != origReplaceFirst {
		t.Fatalf("cached Replaces mutated: got %q want %q", got, origReplaceFirst)
	}

	// Verify cloneToolContract also isolates ActiveTools[i].TierBySandbox when populated.
	synthetic := ToolContractFile{
		SchemaVersion: "1",
		ActiveTools: []ToolContractSpec{
			{Name: "t1", TierBySandbox: map[string]string{"linux_bwrap": "A"}},
		},
	}
	cloned := cloneToolContract(synthetic)
	cloned.ActiveTools[0].TierBySandbox["linux_bwrap"] = "C"
	if synthetic.ActiveTools[0].TierBySandbox["linux_bwrap"] != "A" {
		t.Fatalf("cloneToolContract did not isolate ActiveTools.TierBySandbox")
	}

	// Concurrent -race stress test: readers + aggressive mutators on returned copies.
	const workers = 24
	const iters = 25
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for range iters {
				c, loadErr := LoadToolContract()
				if loadErr != nil {
					t.Errorf("concurrent LoadToolContract: %v", loadErr)
					return
				}
				if len(c.ActiveTools) != origActiveLen {
					t.Errorf("concurrent ActiveTools len=%d want %d", len(c.ActiveTools), origActiveLen)
					return
				}
				c.ActiveTools[0].Name = "race_mutated"
				c.V2LifecycleBlueprint[v2SandboxIdx].TierBySandbox[origSandboxKey] = "Z"
				c.V2LifecycleBlueprint[v2OverrideIdx].TierOverrides[origOverrideKey] = "Z"
				c.V2LifecycleBlueprint[v2ReplacesIdx].Replaces[0] = "race_mutated"
				if !IsIdempotentTool("list_actions") || IsIdempotentTool("run_action") {
					t.Errorf("concurrent IsIdempotentTool mismatch")
					return
				}
			}
		}()
	}
	wg.Wait()
}
