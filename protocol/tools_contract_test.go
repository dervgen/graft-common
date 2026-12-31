package protocol

import (
	"encoding/json"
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

	if len(c.V2LifecycleBlueprint) != 0 {
		t.Errorf("embedded protocol/tools.json must not populate V2LifecycleBlueprint, got %d entries", len(c.V2LifecycleBlueprint))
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

func TestToolsJSONOmitsDeadV2LifecycleBlueprint(t *testing.T) {
	// GC-ARCH-01: embedded protocol/tools.json must not carry the unused v2_lifecycle_blueprint payload.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(embeddedToolsJSON, &raw); err != nil {
		t.Fatalf("unmarshal embedded tools.json: %v", err)
	}
	if _, exists := raw["v2_lifecycle_blueprint"]; exists {
		t.Fatalf("protocol/tools.json must not contain dead v2_lifecycle_blueprint key")
	}

	c, err := LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	if len(c.V2LifecycleBlueprint) != 0 {
		t.Fatalf("expected empty V2LifecycleBlueprint, got %d entries", len(c.V2LifecycleBlueprint))
	}

	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal ToolContractFile: %v", err)
	}
	var roundTrip map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatalf("unmarshal round-trip ToolContractFile: %v", err)
	}
	if _, exists := roundTrip["v2_lifecycle_blueprint"]; exists {
		t.Fatalf("marshaled ToolContractFile must omit empty v2_lifecycle_blueprint key")
	}
}

func TestLoadToolContractDefensiveCopyAndRace(t *testing.T) {
	// GC-QUAL-02: LoadToolContract must cache parsed tools.json via sync.Once and return
	// an isolated deep copy so caller mutations never corrupt cached state or race.
	orig, err := LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	if len(orig.ActiveTools) == 0 {
		t.Fatalf("expected non-empty active_tools")
	}
	if len(orig.V2LifecycleBlueprint) != 0 {
		t.Fatalf("expected empty v2_lifecycle_blueprint, got %d entries", len(orig.V2LifecycleBlueprint))
	}
	origFirstActive := orig.ActiveTools[0].Name
	origFirstTierLen := len(orig.ActiveTools[0].TierBySandbox)
	origActiveLen := len(orig.ActiveTools)

	// Mutate top-level and nested slice/map fields on the returned copy.
	orig.SchemaVersion = "mutated"
	orig.ActiveTools[0].Name = "mutated_tool"
	orig.ActiveTools[0].TierBySandbox = map[string]string{"linux_bwrap": "Z"}
	orig.ActiveTools = orig.ActiveTools[:1]
	orig.V2LifecycleBlueprint = []V2ToolBlueprintEntry{{Name: "injected"}}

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
	if len(fresh.ActiveTools[0].TierBySandbox) != origFirstTierLen {
		t.Fatalf("cached ActiveTools[0].TierBySandbox mutated: len=%d want %d", len(fresh.ActiveTools[0].TierBySandbox), origFirstTierLen)
	}
	if len(fresh.V2LifecycleBlueprint) != 0 {
		t.Fatalf("cached V2LifecycleBlueprint mutated: len=%d want 0", len(fresh.V2LifecycleBlueprint))
	}

	// Verify cloneToolContract isolates nested maps and slices when populated on synthetic contracts.
	synthetic := ToolContractFile{
		SchemaVersion: "1",
		ActiveTools: []ToolContractSpec{
			{Name: "t1", TierBySandbox: map[string]string{"linux_bwrap": "A"}},
		},
		V2LifecycleBlueprint: []V2ToolBlueprintEntry{
			{
				Name:          "legacy_v2",
				TierBySandbox: map[string]string{"linux_bwrap": "A"},
				TierOverrides: map[string]string{"target=ssh": "B"},
				Replaces:      []string{"old_tool"},
			},
		},
	}
	cloned := cloneToolContract(synthetic)
	cloned.ActiveTools[0].TierBySandbox["linux_bwrap"] = "C"
	cloned.ActiveTools[0].TierBySandbox["injected"] = "C"
	cloned.V2LifecycleBlueprint[0].TierBySandbox["linux_bwrap"] = "Z"
	cloned.V2LifecycleBlueprint[0].TierBySandbox["injected"] = "Z"
	cloned.V2LifecycleBlueprint[0].TierOverrides["target=ssh"] = "Z"
	cloned.V2LifecycleBlueprint[0].TierOverrides["injected"] = "Z"
	cloned.V2LifecycleBlueprint[0].Replaces[0] = "mutated_replace"
	if synthetic.ActiveTools[0].TierBySandbox["linux_bwrap"] != "A" {
		t.Fatalf("cloneToolContract did not isolate ActiveTools.TierBySandbox")
	}
	if _, injected := synthetic.ActiveTools[0].TierBySandbox["injected"]; injected {
		t.Fatalf("cloneToolContract leaked injected key into ActiveTools.TierBySandbox")
	}
	if synthetic.V2LifecycleBlueprint[0].TierBySandbox["linux_bwrap"] != "A" {
		t.Fatalf("cloneToolContract did not isolate V2LifecycleBlueprint.TierBySandbox")
	}
	if _, injected := synthetic.V2LifecycleBlueprint[0].TierBySandbox["injected"]; injected {
		t.Fatalf("cloneToolContract leaked injected key into V2LifecycleBlueprint.TierBySandbox")
	}
	if synthetic.V2LifecycleBlueprint[0].TierOverrides["target=ssh"] != "B" {
		t.Fatalf("cloneToolContract did not isolate V2LifecycleBlueprint.TierOverrides")
	}
	if _, injected := synthetic.V2LifecycleBlueprint[0].TierOverrides["injected"]; injected {
		t.Fatalf("cloneToolContract leaked injected key into V2LifecycleBlueprint.TierOverrides")
	}
	if synthetic.V2LifecycleBlueprint[0].Replaces[0] != "old_tool" {
		t.Fatalf("cloneToolContract did not isolate V2LifecycleBlueprint.Replaces")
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
				if len(c.V2LifecycleBlueprint) != 0 {
					t.Errorf("concurrent V2LifecycleBlueprint len=%d want 0", len(c.V2LifecycleBlueprint))
					return
				}
				c.SchemaVersion = "race_mutated"
				c.ActiveTools[0].Name = "race_mutated"
				c.ActiveTools[0].TierBySandbox = map[string]string{"linux_bwrap": "Z"}
				c.ActiveTools = c.ActiveTools[:1]
				if !IsIdempotentTool("list_actions") || IsIdempotentTool("run_action") {
					t.Errorf("concurrent IsIdempotentTool mismatch")
					return
				}
			}
		}()
	}
	wg.Wait()
}
