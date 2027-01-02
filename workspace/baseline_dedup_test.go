package workspace

import (
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPlanBaselineDeduplicationZeroIOBoundary(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "baseline_dedup.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse baseline_dedup.go: %v", err)
	}
	forbidden := []string{"os", "os/exec", "io", "path/filepath", "syscall"}
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if slices.Contains(forbidden, path) {
			t.Fatalf("ARCH-59-08 violation: baseline_dedup.go must remain zero host-I/O, found import %q", path)
		}
	}
}

func TestNormalizeBaselineRepoKey(t *testing.T) {
	cases := []struct {
		repoURL string
		repo    string
		want    string
	}{
		{"https://github.com/DervGen/graft-server.git", "graft-server", "github.com/dervgen/graft-server"},
		{"https://github.com/dervgen/graft-server/", "", "github.com/dervgen/graft-server"},
		{"git@github.com:dervgen/graft-server.git", "", "github.com/dervgen/graft-server"},
		{"", "dervgen/graft-client", "github.com/dervgen/graft-client"},
		{"", "local-only-dir", ""},
		{"", "", ""},
	}
	for _, tc := range cases {
		if got := NormalizeBaselineRepoKey(tc.repoURL, tc.repo); got != tc.want {
			t.Errorf("NormalizeBaselineRepoKey(%q, %q) = %q, want %q", tc.repoURL, tc.repo, got, tc.want)
		}
	}
}

func TestPlanBaselineDeduplicationCanonicalElectionAndMonotonicBounds(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	all := []Workspace{
		// Duplicate group 1: read + exec on same repo/branch; read has later ExpiresAt.
		{
			ID:          "ws_read_dup",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-server.git",
			Repo:        "dervgen/graft-server",
			Branch:      "main",
			Mode:        ModeRead,
			ForkCeiling: ModeRead,
			SyncedAt:    now.Add(-10 * time.Minute),
			ExpiresAt:   now.Add(48 * time.Hour),
		},
		{
			ID:          "ws_exec_canon",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-server",
			Repo:        "graft-server",
			Branch:      "main",
			Mode:        ModeRead,
			ForkCeiling: ModeExec,
			SyncedAt:    now.Add(-20 * time.Minute),
			ExpiresAt:   now.Add(24 * time.Hour),
		},
		// Different branch: must NOT merge with main.
		{
			ID:          "ws_release_branch",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-server",
			Branch:      "release/v1.20",
			Mode:        ModeRead,
			ForkCeiling: ModeRead,
		},
		// Explicit SHA locked baseline: must NOT merge with branch baseline.
		{
			ID:            "ws_sha_locked",
			Kind:          KindBaseline,
			RepoURL:       "https://github.com/dervgen/graft-server",
			Branch:        "main",
			BaseSHA:       "0123456789abcdef0123456789abcdef01234567",
			BaseRefSource: BaseRefSourceExplicitSHA,
			Mode:          ModeRead,
		},
		// Session workspace: must be ignored.
		{
			ID:      "ws_session_1",
			Kind:    KindSession,
			RepoURL: "https://github.com/dervgen/graft-server",
			Branch:  "main",
			Mode:    ModeExec,
		},
		// Duplicate group 2: two Pinned baselines -> neither in RedundantIDs.
		{
			ID:          "ws_pin_a",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-client",
			Branch:      "main",
			Mode:        ModeRead,
			ForkCeiling: ModeExec,
			Pinned:      true,
		},
		{
			ID:          "ws_pin_b",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-client",
			Branch:      "main",
			Mode:        ModeRead,
			ForkCeiling: ModeRead,
			Pinned:      true,
		},
		// Duplicate group 3: unpinned duplicate actively referenced -> SkippedActiveRefs.
		{
			ID:          "ws_ref_canon",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-common",
			Branch:      "main",
			Mode:        ModeRead,
			ForkCeiling: ModeExec,
		},
		{
			ID:          "ws_ref_active",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-common",
			Branch:      "main",
			Mode:        ModeRead,
			ForkCeiling: ModeRead,
		},
	}

	refs := map[string]bool{"ws_ref_active": true}
	plan := PlanBaselineDeduplication(all, refs)
	if len(plan.Groups) != 3 {
		t.Fatalf("expected 3 dedup groups, got %d: %+v", len(plan.Groups), plan.Groups)
	}
	if !slices.Equal(plan.RedundantIDs, []string{"ws_read_dup"}) {
		t.Fatalf("RedundantIDs = %v, want [ws_read_dup]", plan.RedundantIDs)
	}
	if !slices.Equal(plan.ProtectedPinned, []string{"ws_pin_b"}) {
		t.Fatalf("ProtectedPinned = %v, want [ws_pin_b]", plan.ProtectedPinned)
	}
	if !slices.Equal(plan.SkippedActiveRefs, []string{"ws_ref_active"}) {
		t.Fatalf("SkippedActiveRefs = %v, want [ws_ref_active]", plan.SkippedActiveRefs)
	}

	// Verify graft-server group monotonic bounds.
	var srvGroup BaselineDedupGroup
	for _, g := range plan.Groups {
		if g.RepoKey == "github.com/dervgen/graft-server" {
			srvGroup = g
			break
		}
	}
	if srvGroup.CanonicalID != "ws_exec_canon" {
		t.Fatalf("CanonicalID = %q, want ws_exec_canon", srvGroup.CanonicalID)
	}
	if srvGroup.MergedForkCeiling != ModeExec {
		t.Fatalf("MergedForkCeiling = %q, want exec", srvGroup.MergedForkCeiling)
	}
	if !srvGroup.MergedExpiresAt.Equal(now.Add(48 * time.Hour)) {
		t.Fatalf("MergedExpiresAt = %v, want %v", srvGroup.MergedExpiresAt, now.Add(48*time.Hour))
	}
	if srvGroup.MergedNeverExpires {
		t.Fatalf("MergedNeverExpires = true for finite-TTL group, want false")
	}
}

func TestPlanBaselineDeduplicationNeverExpiresMonotonicUpgrade(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	all := []Workspace{
		{
			ID:          "ws_exec_finite",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-server",
			Branch:      "main",
			Mode:        ModeExec,
			ForkCeiling: ModeExec,
			ExpiresAt:   now.Add(24 * time.Hour),
		},
		{
			ID:          "ws_read_forever",
			Kind:        KindBaseline,
			RepoURL:     "https://github.com/dervgen/graft-server.git",
			Branch:      "main",
			Mode:        ModeRead,
			ForkCeiling: ModeRead,
			// Zero ExpiresAt => never expires.
		},
	}

	plan := PlanBaselineDeduplication(all, nil)
	if len(plan.Groups) != 1 {
		t.Fatalf("expected 1 group, got %d", len(plan.Groups))
	}
	grp := plan.Groups[0]
	if grp.CanonicalID != "ws_exec_finite" {
		t.Fatalf("CanonicalID = %q, want ws_exec_finite", grp.CanonicalID)
	}
	if !grp.MergedNeverExpires || !grp.MergedExpiresAt.IsZero() {
		t.Fatalf("expected MergedNeverExpires=true and zero MergedExpiresAt, got never=%v exp=%v", grp.MergedNeverExpires, grp.MergedExpiresAt)
	}
	if !slices.Equal(grp.RedundantIDs, []string{"ws_read_forever"}) {
		t.Fatalf("RedundantIDs = %v, want [ws_read_forever]", grp.RedundantIDs)
	}
}
