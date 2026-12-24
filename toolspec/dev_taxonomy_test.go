package toolspec

import (
	"reflect"
	"testing"
)

func TestAllDevSubGroupsInvariants(t *testing.T) {
	subs := AllDevSubGroups()
	if len(subs) != 8 {
		t.Fatalf("len(AllDevSubGroups()) = %d, want 8", len(subs))
	}
	seenID := make(map[string]bool, len(subs))
	seenCat := make(map[CommandCategory]bool, len(subs))
	for _, s := range subs {
		if s.Parent != DevUmbrellaGroup {
			t.Fatalf("sub-group %q has parent %q, want %q", s.ID, s.Parent, DevUmbrellaGroup)
		}
		if seenID[s.ID] {
			t.Fatalf("duplicate dev sub-group %q", s.ID)
		}
		seenID[s.ID] = true
		if seenCat[s.Category] {
			t.Fatalf("duplicate command category %q", s.Category)
		}
		seenCat[s.Category] = true
		if s.Loop != "inner" && s.Loop != "outer" {
			t.Fatalf("sub-group %q has invalid loop %q", s.ID, s.Loop)
		}
		if s.Description == "" {
			t.Fatalf("sub-group %q missing description", s.ID)
		}
	}
}

func TestExpandDevGroupAlias(t *testing.T) {
	allDev, ok := ExpandDevGroupAlias("DEV")
	if !ok || len(allDev) != 8 {
		t.Fatalf("ExpandDevGroupAlias(DEV) = (%v, %v), want 8 sub-groups", allDev, ok)
	}
	vcsAlias, ok := ExpandDevGroupAlias(" vcs ")
	wantVCS := []string{DevSubGroupVCS, DevSubGroupWorkflow}
	if !ok || !reflect.DeepEqual(vcsAlias, wantVCS) {
		t.Fatalf("ExpandDevGroupAlias(vcs) = (%v, %v), want (%v, true)", vcsAlias, ok, wantVCS)
	}
	single, ok := ExpandDevGroupAlias("dev.env")
	if !ok || !reflect.DeepEqual(single, []string{DevSubGroupEnv}) {
		t.Fatalf("ExpandDevGroupAlias(dev.env) = (%v, %v), want ([dev.env], true)", single, ok)
	}
	if _, ok := ExpandDevGroupAlias("dev.unknown"); ok {
		t.Fatal("expected unknown dev sub-group to return false")
	}
}

func TestNormalizeAndCanonicalCommandCategory(t *testing.T) {
	for _, raw := range []string{"env", "deps", "build", "test", "quality", "check", "vcs", "workflow", "diag", " BUILD "} {
		cat, ok := NormalizeCommandCategory(raw)
		if !ok {
			t.Fatalf("NormalizeCommandCategory(%q) returned false", raw)
		}
		if raw == "check" && CanonicalCommandCategory(cat) != CategoryQuality {
			t.Fatalf("CanonicalCommandCategory(check) = %q, want %q", CanonicalCommandCategory(cat), CategoryQuality)
		}
	}
	if _, ok := NormalizeCommandCategory("arbitrary"); ok {
		t.Fatal("expected unknown category to return false")
	}
}
