package toolspec

import (
	"testing"

	"github.com/dervgen/graft-common/workspace"
)

func TestDefaultCatalogAndAnnotations(t *testing.T) {
	all := DefaultCatalog()
	if len(all) != 29 {
		t.Fatalf("expected 29 orthogonal tools, got %d", len(all))
	}

	readOnly := FilterByMode(all, workspace.ModeRead)
	if len(readOnly) != 10 {
		t.Fatalf("expected 10 read-tier tools, got %d", len(readOnly))
	}
	for _, spec := range readOnly {
		if spec.RequiredMode != workspace.ModeRead {
			t.Fatalf("unexpected tool %q in read mode", spec.Name)
		}
		if spec.Name == "fork_workspace" {
			if spec.Annotations.ReadOnlyHint == nil || *spec.Annotations.ReadOnlyHint {
				t.Fatalf("fork_workspace should declare readOnlyHint=false")
			}
			if spec.Annotations.DestructiveHint == nil || *spec.Annotations.DestructiveHint {
				t.Fatalf("fork_workspace should declare destructiveHint=false")
			}
			continue
		}
		if spec.Name == "sandbox_manage" {
			if spec.Annotations.ReadOnlyHint == nil || *spec.Annotations.ReadOnlyHint {
				t.Fatalf("sandbox_manage should declare readOnlyHint=false")
			}
			if spec.Annotations.DestructiveHint == nil || !*spec.Annotations.DestructiveHint {
				t.Fatalf("sandbox_manage should declare destructiveHint=true")
			}
			props, _ := spec.InputSchema["properties"].(map[string]any)
			scopeProp, _ := props["scope"].(map[string]any)
			enumVals, _ := scopeProp["enum"].([]string)
			foundDup := false
			for _, v := range enumVals {
				if v == "duplicates" {
					foundDup = true
					break
				}
			}
			if !foundDup {
				t.Fatalf("sandbox_manage scope enum %v missing 'duplicates'", enumVals)
			}
			continue
		}
		if spec.Annotations.ReadOnlyHint == nil || !*spec.Annotations.ReadOnlyHint {
			t.Fatalf("read tool %q missing readOnlyHint=true", spec.Name)
		}
	}

	writeTools := FilterByMode(all, workspace.ModeWrite)
	if len(writeTools) != 18 {
		t.Fatalf("expected 18 tools in write mode, got %d", len(writeTools))
	}

	execTools := FilterByMode(all, workspace.ModeExec)
	if len(execTools) != 29 {
		t.Fatalf("expected 29 tools in exec mode, got %d", len(execTools))
	}

	if _, ok := FindSpec(all, "run_command"); ok {
		t.Fatalf("deprecated run_command must not appear in DefaultCatalog()")
	}
	for _, name := range []string{
		"workspace_context", "fork_workspace", "create_workdir", "add_worktree",
		"remove_worktree", "delete_workdir", "prune_workdirs", "sandbox_manage", "inspect_file",
		"run_tests", "run_check", "format_code", "build_project",
		"run_recipe", "manage_deps", "run_custom", "task_status", "task_cancel", "git_manage", "package_publish",
		"list_actions", "run_action",
	} {
		if _, ok := FindSpec(all, name); !ok {
			t.Fatalf("missing %s tool", name)
		}
	}
	for _, roName := range []string{"inspect_file", "run_check", "task_status", "list_actions"} {
		sp, _ := FindSpec(all, roName)
		if sp.Annotations.ReadOnlyHint == nil || !*sp.Annotations.ReadOnlyHint || sp.Annotations.DestructiveHint == nil || *sp.Annotations.DestructiveHint {
			t.Fatalf("%s annotations = %+v, want readOnlyHint=true and destructiveHint=false", roName, sp.Annotations)
		}
	}
	ts, _ := FindSpec(all, "task_status")
	if ts.RequiredMode != workspace.ModeExec {
		t.Fatalf("task_status RequiredMode = %q, want exec", ts.RequiredMode)
	}

	for _, name := range []string{"edit_file", "remove_worktree", "delete_workdir", "prune_workdirs", "sandbox_manage", "run_recipe", "manage_deps", "run_custom", "task_cancel", "run_action"} {
		spec, ok := FindSpec(all, name)
		if !ok {
			t.Fatalf("missing tool %q", name)
		}
		if spec.Annotations.DestructiveHint == nil || !*spec.Annotations.DestructiveHint {
			t.Fatalf("tool %q missing destructiveHint=true", name)
		}
	}
}

func TestCapabilityPolicyHelpers(t *testing.T) {
	tFalse := false
	p := CapabilityPolicy{
		AllowMCPFork:        true,
		AllowMCPGitHub:      true,
		AllowMCPGitHubWrite: &tFalse,
		AllowMCPInitEnv:     true,
		AllowMCPSSH:         false,
		AllowMCPColab:       true,
		AllowMCPFleet:       true,
	}
	if r, w := p.ResolveGitHub(); !r || w {
		t.Fatalf("ResolveGitHub() = (%v, %v), want (true, false)", r, w)
	}
	allGH := CapabilityPolicy{AllowMCPGitHub: true}
	if r, w := allGH.ResolveGitHubForMode(workspace.ModeRead); !r || w {
		t.Fatalf("ResolveGitHubForMode(read) = (%v, %v), want (true, false)", r, w)
	}
	if r, w := allGH.ResolveGitHubForMode(workspace.ModeWrite); !r || !w {
		t.Fatalf("ResolveGitHubForMode(write) = (%v, %v), want (true, true)", r, w)
	}
	m := p.ToMap()
	if !m["allow_mcp_fork"] || !m["allow_mcp_github"] || !m["allow_mcp_github_read"] || m["allow_mcp_github_write"] || !m["allow_mcp_initenv"] || m["allow_mcp_ssh"] || !m["allow_mcp_colab"] || !m["allow_mcp_fleet"] {
		t.Fatalf("unexpected ToMap(): %v", m)
	}
}

func TestCatalogExactPreallocation(t *testing.T) {
	// GC-ARCH-01: GitHubCatalog and CatalogWithCapabilityOptions must preallocate exact capacity
	// without stale hardcoded counts causing reallocation or wasted backing slots.
	wantGH := len(GitHubReadCatalog()) + len(GitHubWriteCatalog())
	gh := GitHubCatalog()
	if len(gh) != wantGH {
		t.Fatalf("GitHubCatalog len = %d, want %d", len(gh), wantGH)
	}
	if cap(gh) != len(gh) {
		t.Fatalf("GitHubCatalog cap = %d, want exact preallocation %d", cap(gh), len(gh))
	}

	tTrue := true
	tFalse := false
	policies := []struct {
		name string
		pol  CapabilityPolicy
	}{
		{"empty", CapabilityPolicy{}},
		{"github_read_only", CapabilityPolicy{AllowMCPGitHubRead: &tTrue, AllowMCPGitHubWrite: &tFalse}},
		{"github_all", CapabilityPolicy{AllowMCPGitHub: true}},
		{"all_enabled", CapabilityPolicy{
			AllowMCPFork: true, AllowMCPGitHub: true, AllowMCPInitEnv: true,
			AllowMCPSSH: true, AllowMCPColab: true, AllowMCPFleet: true,
		}},
	}
	for _, tc := range policies {
		specs := CatalogWithCapabilityOptions(tc.pol)
		if cap(specs) != len(specs) {
			t.Fatalf("CatalogWithCapabilityOptions(%s): cap=%d want exact preallocation len=%d", tc.name, cap(specs), len(specs))
		}
	}
}
