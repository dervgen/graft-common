package toolspec

import (
	"strings"
	"testing"

	"github.com/dervgen/graft-common/workspace"
)

func TestCatalogWithCapabilityOptionsInvariants(t *testing.T) {
	tTrue := true
	allPolicies := []CapabilityPolicy{
		{},
		{AllowMCPFork: true},
		{AllowMCPGitHub: true, AllowMCPGitHubRead: &tTrue, AllowMCPGitHubWrite: &tTrue},
		{AllowMCPFork: true, AllowMCPGitHub: true, AllowMCPInitEnv: true, AllowMCPSSH: true, AllowMCPColab: true, AllowMCPFleet: true},
		{AllowMCPFork: true, AllowMCPGitHub: true, AllowMCPInitEnv: true, AllowMCPSSH: true, AllowMCPColab: true, AllowMCPFleet: true, AllowLegacyRunCommand: true},
	}
	for idx, pol := range allPolicies {
		specs := CatalogWithCapabilityOptions(pol)
		seen := make(map[string]bool, len(specs))
		for _, spec := range specs {
			if strings.TrimSpace(spec.Name) == "" {
				t.Fatalf("policy[%d]: empty tool name", idx)
			}
			if seen[spec.Name] {
				t.Fatalf("policy[%d]: duplicate tool %q", idx, spec.Name)
			}
			seen[spec.Name] = true
			if strings.TrimSpace(spec.Annotations.Title) == "" || strings.TrimSpace(spec.Description) == "" {
				t.Fatalf("policy[%d]: tool %q missing title or description", idx, spec.Name)
			}
			if !spec.RequiredMode.Valid() {
				t.Fatalf("policy[%d]: tool %q has invalid RequiredMode %q", idx, spec.Name, spec.RequiredMode)
			}
		}
		if len(FilterByMode(specs, workspace.ModeRead)) > len(FilterByMode(specs, workspace.ModeWrite)) {
			t.Fatalf("policy[%d]: read-mode tools exceeded write-mode tools", idx)
		}
		if len(FilterByMode(specs, workspace.ModeWrite)) > len(FilterByMode(specs, workspace.ModeExec)) {
			t.Fatalf("policy[%d]: write-mode tools exceeded exec-mode tools", idx)
		}
	}
}

func TestFindSpecMissingReturnsFalse(t *testing.T) {
	if _, ok := FindSpec(DefaultCatalog(), "nonexistent_tool"); ok {
		t.Fatal("expected FindSpec to return false for unknown tool")
	}
}
