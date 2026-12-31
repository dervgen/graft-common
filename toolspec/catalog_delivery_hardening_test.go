package toolspec

import (
	"strings"
	"testing"
)

func TestDeliveryHardeningToolSchemas(t *testing.T) {
	byName := make(map[string]ToolSpec)
	for _, cat := range [][]ToolSpec{DefaultCatalog(), GitHubCatalog(), FleetCatalog()} {
		for _, spec := range cat {
			byName[spec.Name] = spec
		}
	}

	for _, toolName := range []string{"search_text", "fleet_inspect"} {
		spec, ok := byName[toolName]
		if !ok {
			t.Fatalf("missing tool %q in DefaultCatalog", toolName)
		}
		props, _ := spec.InputSchema["properties"].(map[string]any)
		exProp, ok := props["exclude_globs"].(map[string]any)
		if !ok {
			t.Fatalf("%s missing exclude_globs property", toolName)
		}
		if exProp["type"] != "array" {
			t.Fatalf("%s exclude_globs type=%v, want array", toolName, exProp["type"])
		}
	}

	mergeSpec, ok := byName["github_merge_pr"]
	if !ok {
		t.Fatal("missing github_merge_pr in DefaultCatalog")
	}
	props, _ := mergeSpec.InputSchema["properties"].(map[string]any)
	cleanupProp, ok := props["cleanup_worktree"].(map[string]any)
	if !ok {
		t.Fatal("github_merge_pr missing cleanup_worktree property")
	}
	desc, _ := cleanupProp["description"].(string)
	if !strings.Contains(desc, "false") || !strings.Contains(desc, "auto_cleanup_merged_pr") {
		t.Fatalf("github_merge_pr cleanup_worktree description should document false override: %q", desc)
	}
}
