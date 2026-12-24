package toolspec

import (
	"slices"
	"testing"
)

func TestSandboxedExecToolsContract(t *testing.T) {
	tools := SandboxedExecTools()
	if !slices.IsSorted(tools) {
		t.Fatalf("SandboxedExecTools must be sorted for BinarySearch: %v", tools)
	}
	wantPresent := []string{
		"run_command", "run_tests", "run_check", "format_code",
		"build_project", "run_recipe", "manage_deps", "run_custom",
		"dev_env", "package_publish", "init_workspace_env",
	}
	for _, name := range wantPresent {
		if !IsSandboxedExecTool(name) {
			t.Errorf("IsSandboxedExecTool(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"read_file", "list_files", "edit_file", "github_pr_status", ""} {
		if IsSandboxedExecTool(name) {
			t.Errorf("IsSandboxedExecTool(%q) = true, want false", name)
		}
	}

	// Verify mutating the returned slice does not mutate the package SSOT.
	tools[0] = "mutated"
	if !IsSandboxedExecTool("build_project") {
		t.Fatal("mutating SandboxedExecTools() result affected IsSandboxedExecTool")
	}

	// Every non-legacy tool in SandboxedExecTools must exist in the toolspec catalogs.
	catalog := make(map[string]bool)
	for _, s := range DefaultCatalog() {
		catalog[s.Name] = true
	}
	for _, s := range InitEnvCatalog() {
		catalog[s.Name] = true
	}
	for _, name := range SandboxedExecTools() {
		if name == "run_command" {
			continue // legacy alias
		}
		if !catalog[name] {
			t.Errorf("SandboxedExecTools entry %q not found in DefaultCatalog/InitEnvCatalog", name)
		}
	}
}
