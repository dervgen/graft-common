package workspace

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBaselineReadOnlyAndForkCeiling(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "workspaces.json")
	reg, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatalf("NewPersistentRegistry: %v", err)
	}

	ws := Workspace{
		ID:              "ws_base_1",
		Repo:            "graft-common",
		Branch:          "main",
		BaseSHA:         "abc123",
		Root:            "/tmp/base",
		Mode:            ModeExec,
		Kind:            KindBaseline,
		HeadSnapshotSHA: "abc123",
	}
	if err := reg.Register(ws); err != nil {
		t.Fatalf("Register baseline: %v", err)
	}
	got, err := reg.Get("ws_base_1")
	if err != nil {
		t.Fatalf("Get baseline: %v", err)
	}
	if !got.IsReadOnly() || !got.ReadOnly {
		t.Fatalf("expected baseline workspace to be read-only, got %+v", got)
	}
	if got.EffectiveForkCeiling() != ModeExec {
		t.Fatalf("EffectiveForkCeiling = %q, want exec", got.EffectiveForkCeiling())
	}
	if got.HeadSnapshotSHA != "abc123" {
		t.Fatalf("HeadSnapshotSHA = %q, want abc123", got.HeadSnapshotSHA)
	}

	// Reload from disk and verify round-trip.
	reloaded, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatalf("reload NewPersistentRegistry: %v", err)
	}
	got2, err := reloaded.Get("ws_base_1")
	if err != nil {
		t.Fatalf("reloaded Get: %v", err)
	}
	if !got2.ReadOnly || got2.ForkCeiling != ModeExec || got2.HeadSnapshotSHA != "abc123" {
		t.Fatalf("reloaded baseline mismatch: %+v", got2)
	}

	// Invalid fork_ceiling must be rejected.
	bad := ws
	bad.ID = "ws_bad_ceiling"
	bad.ForkCeiling = PermissionMode("bogus")
	if err := reg.Register(bad); err == nil {
		t.Fatal("expected invalid fork_ceiling error")
	}
}

func TestStorageBackendKindAndIDs(t *testing.T) {
	for _, raw := range []string{"git_worktree", "reflink_shared", "bwrap_overlay", "shared_clone"} {
		k, err := ParseStorageBackendKind(raw)
		if err != nil || !k.Valid() {
			t.Fatalf("ParseStorageBackendKind(%q) = (%q, %v)", raw, k, err)
		}
	}
	if _, err := ParseStorageBackendKind("overlayfs_root"); err == nil {
		t.Fatal("expected invalid storage backend error")
	}

	wdID, err := NewWorkdirID()
	if err != nil {
		t.Fatalf("NewWorkdirID: %v", err)
	}
	if err := ValidateWorkdirID(wdID); err != nil {
		t.Fatalf("ValidateWorkdirID(%q): %v", wdID, err)
	}
	if err := ValidateWorkdirID("ws_1234567890ab"); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("expected ErrInvalidID for wrong prefix, got %v", err)
	}

	wtID, err := NewWorktreeID()
	if err != nil {
		t.Fatalf("NewWorktreeID: %v", err)
	}
	if err := ValidateWorktreeID(wtID); err != nil {
		t.Fatalf("ValidateWorktreeID(%q): %v", wtID, err)
	}
	if err := ValidateWorktreeID("wt_short"); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("expected ErrInvalidID for short wt id, got %v", err)
	}

	if err := ValidateMountAlias("graft-common"); err != nil {
		t.Fatalf("ValidateMountAlias(graft-common): %v", err)
	}
	if err := ValidateMountAlias("../escape"); err == nil {
		t.Fatal("expected invalid mount alias error")
	}
}

func TestWorkdirRegistryLifecycleAndPersistence(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "workdirs.json")
	reg, err := NewPersistentWorkdirRegistry(statePath)
	if err != nil {
		t.Fatalf("NewPersistentWorkdirRegistry: %v", err)
	}
	baseTime := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	reg.now = func() time.Time { return baseTime }

	wdID, err := NewWorkdirID()
	if err != nil {
		t.Fatalf("NewWorkdirID: %v", err)
	}
	wtID, err := NewWorktreeID()
	if err != nil {
		t.Fatalf("NewWorktreeID: %v", err)
	}

	wd := Workdir{
		ID:      wdID,
		Purpose: "plan0028-multi-repo",
		Mode:    ModeExec,
		Root:    "/sandbox/workdirs/" + wdID,
		RoMounts: map[string]RoMountSpec{
			"graft-common": {
				Alias:             "graft-common",
				Repo:              "dervgen/graft-common",
				SourceWorkspaceID: "ws_graft_common",
				BaseSHA:           "sha111",
				Root:              "/sandbox/heads/graft-common/sha111",
			},
			"graft-server": {
				Alias:             "graft-server",
				Repo:              "dervgen/graft-server",
				SourceWorkspaceID: "ws_graft_server",
				BaseSHA:           "sha222",
				Root:              "/sandbox/heads/graft-server/sha222",
			},
		},
		ExpiresAt: baseTime.Add(12 * time.Hour),
	}
	if err := reg.RegisterWorkdir(wd); err != nil {
		t.Fatalf("RegisterWorkdir: %v", err)
	}

	// Verify MCP JSON omits host paths (Root, UpperDir, WorkDir).
	rawJSON, err := json.Marshal(wd)
	if err != nil {
		t.Fatalf("json.Marshal(wd): %v", err)
	}
	if strings.Contains(string(rawJSON), "/sandbox/") {
		t.Fatalf("MCP JSON must not leak host paths: %s", string(rawJSON))
	}

	// Upgrade RO mount "graft-common" to a writable worktree.
	updated, err := reg.AddWorktree(wdID, Worktree{
		ID:                wtID,
		WorkdirID:         wdID,
		Alias:             "graft-common",
		Repo:              "dervgen/graft-common",
		SourceWorkspaceID: "ws_graft_common",
		Branch:            "feat/workdir",
		BaseSHA:           "sha111",
		Backend:           StorageBackendReflinkShared,
		Root:              "/sandbox/workdirs/" + wdID + "/graft-common",
	})
	if err != nil {
		t.Fatalf("AddWorktree: %v", err)
	}
	if _, stillRO := updated.RoMounts["graft-common"]; stillRO {
		t.Fatal("expected RoMount graft-common to be removed when upgraded to writable worktree")
	}
	if _, hasRO := updated.RoMounts["graft-server"]; !hasRO {
		t.Fatal("expected sibling RoMount graft-server to remain intact")
	}
	if wt, ok := updated.Worktrees["graft-common"]; !ok || wt.Backend != StorageBackendReflinkShared {
		t.Fatalf("unexpected worktree entry: %+v", wt)
	}

	// Reload from disk and verify host paths and worktree state survive restart.
	reloaded, err := NewPersistentWorkdirRegistry(statePath)
	if err != nil {
		t.Fatalf("reload NewPersistentWorkdirRegistry: %v", err)
	}
	reloaded.now = func() time.Time { return baseTime.Add(time.Hour) }
	got, err := reloaded.GetWorkdir(wdID)
	if err != nil {
		t.Fatalf("reloaded GetWorkdir: %v", err)
	}
	if got.Root != "/sandbox/workdirs/"+wdID {
		t.Fatalf("reloaded Root = %q", got.Root)
	}
	if got.Worktrees["graft-common"].Root == "" {
		t.Fatal("expected persisted worktree Root to be restored on reload")
	}

	// Remove worktree by wtID.
	removed, afterRemove, err := reloaded.RemoveWorktree(wdID, wtID)
	if err != nil {
		t.Fatalf("RemoveWorktree by ID: %v", err)
	}
	if removed.Alias != "graft-common" || len(afterRemove.Worktrees) != 0 {
		t.Fatalf("unexpected RemoveWorktree result: removed=%+v remaining=%d", removed, len(afterRemove.Worktrees))
	}

	// Delete workdir.
	if _, err := reloaded.DeleteWorkdir(wdID); err != nil {
		t.Fatalf("DeleteWorkdir: %v", err)
	}
	if _, err := reloaded.GetWorkdir(wdID); !errors.Is(err, ErrWorkdirNotFound) {
		t.Fatalf("expected ErrWorkdirNotFound after delete, got %v", err)
	}
}

func TestWorkdirEvictionAndConcurrentLocks(t *testing.T) {
	reg := NewWorkdirRegistry()
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	reg.now = func() time.Time { return t0 }

	idOld := "wd_000000000001"
	idNew := "wd_000000000002"
	idPin := "wd_000000000003"
	for _, wd := range []Workdir{
		{ID: idOld, Mode: ModeWrite, Root: "/tmp/1", CreatedAt: t0.Add(-2 * time.Hour), LastUsedAt: t0.Add(-2 * time.Hour)},
		{ID: idNew, Mode: ModeWrite, Root: "/tmp/2", CreatedAt: t0.Add(-1 * time.Hour), LastUsedAt: t0.Add(-1 * time.Hour)},
		{ID: idPin, Mode: ModeWrite, Root: "/tmp/3", Pinned: true, CreatedAt: t0.Add(-3 * time.Hour), LastUsedAt: t0.Add(-3 * time.Hour)},
	} {
		if err := reg.RegisterWorkdir(wd); err != nil {
			t.Fatalf("RegisterWorkdir(%s): %v", wd.ID, err)
		}
	}

	cands := reg.EvictionCandidates(t0)
	if len(cands) != 2 || cands[0].ID != idOld || cands[1].ID != idNew {
		t.Fatalf("unexpected EvictionCandidates: %+v", cands)
	}

	// Exercise refcounted per-workdir Lock under -race.
	var wg sync.WaitGroup
	counter := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := reg.Lock(idOld)
			counter++
			unlock()
			unlock() // idempotent
		}()
	}
	wg.Wait()
	if counter != 8 {
		t.Fatalf("counter = %d, want 8", counter)
	}
}
