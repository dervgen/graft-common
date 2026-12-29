package toolspec

import "testing"

func TestRFC0040Phase2ListWorkspacesAllSchema(t *testing.T) {
	var spec *ToolSpec
	for _, s := range DefaultCatalog() {
		if s.Name == "list_workspaces" {
			cp := s
			spec = &cp
			break
		}
	}
	if spec == nil {
		t.Fatal("list_workspaces missing from DefaultCatalog")
	}
	if spec.Annotations.ReadOnlyHint == nil || !*spec.Annotations.ReadOnlyHint {
		t.Fatal("list_workspaces must remain ReadOnlyHint=true (zero-popup)")
	}
	props, _ := spec.InputSchema["properties"].(map[string]any)
	for _, k := range []string{"all", "repo", "limit", "include_workdirs", "include_sandbox_status", "include_limits"} {
		if _, ok := props[k]; !ok {
			t.Fatalf("list_workspaces InputSchema missing property %q", k)
		}
	}
	outProps, _ := spec.OutputSchema["properties"].(map[string]any)
	for _, k := range []string{"session_workspaces", "total_session_count", "truncated", "binding_scope", "workdirs"} {
		if _, ok := outProps[k]; !ok {
			t.Fatalf("list_workspaces OutputSchema missing property %q", k)
		}
	}
}
