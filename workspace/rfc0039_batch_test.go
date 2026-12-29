package workspace

import (
	"errors"
	"testing"
)

func TestReviewStoreBatchRecordAtomicAndRollback(t *testing.T) {
	dir := t.TempDir()
	store, err := NewReviewStore(dir)
	if err != nil {
		t.Fatalf("NewReviewStore: %v", err)
	}
	_, err = store.Create(ReviewCampaign{
		ID:    "audit-1",
		Title: "SOTA Audit",
		Repos: []ReviewRepoEntry{
			{Repo: "org/repo-a", Status: "pending"},
			{Repo: "org/repo-b", Status: "pending"},
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	seed, err := store.UpsertFinding("audit-1", ReviewFinding{
		ID:       "f_seed",
		Repo:     "org/repo-a",
		Severity: "P2",
		Category: "debt",
		Title:    "Seed finding to delete",
	})
	if err != nil {
		t.Fatalf("UpsertFinding seed: %v", err)
	}

	// Atomically delete seed, insert 2 findings (with auto IDs), and mark 2 repos reviewed.
	statusReviewed := "reviewed"
	shaA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sumA := "Repo A clean"
	res, err := store.BatchRecord(
		"audit-1",
		[]ReviewFinding{
			{Repo: "org/repo-a", Severity: "P0", Category: "arch", Path: "a.go", Line: 10, Title: "Finding A1"},
			{Repo: "org/repo-b", Severity: "P1", Category: "perf", Path: "b.go", Line: 20, Title: "Finding B1"},
		},
		[]ReviewRepoBatchUpdate{
			{Repo: "org/repo-a", Update: ReviewRepoUpdate{Status: &statusReviewed, ReviewedSHA: &shaA, Summary: &sumA}},
			{Repo: "org/repo-b", Update: ReviewRepoUpdate{Status: &statusReviewed, ReviewedSHA: &shaB}},
		},
		[]string{seed.ID},
	)
	if err != nil {
		t.Fatalf("BatchRecord: %v", err)
	}
	if len(res.SavedFindings) != 2 {
		t.Fatalf("saved findings = %d, want 2", len(res.SavedFindings))
	}
	if res.SavedFindings[0].ID == "" || res.SavedFindings[1].ID == "" || res.SavedFindings[0].ID == res.SavedFindings[1].ID {
		t.Fatalf("expected distinct non-empty auto-generated finding IDs: %+v", res.SavedFindings)
	}
	if len(res.UpdatedRepos) != 2 {
		t.Fatalf("updated repos = %d, want 2", len(res.UpdatedRepos))
	}
	if len(res.DeletedFindingIDs) != 1 || res.DeletedFindingIDs[0] != seed.ID {
		t.Fatalf("deleted_finding_ids = %v, want [%s]", res.DeletedFindingIDs, seed.ID)
	}

	reloaded, err := store.Get("audit-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(reloaded.Findings) != 2 {
		t.Fatalf("persisted findings = %d, want 2", len(reloaded.Findings))
	}
	for _, r := range reloaded.Repos {
		if r.Status != "reviewed" {
			t.Fatalf("repo %s status = %q, want reviewed", r.Repo, r.Status)
		}
	}

	// Atomicity check: invalid 2nd finding must abort the entire batch without applying the 1st finding or delete.
	badStatus := "invalid_status"
	_, err = store.BatchRecord(
		"audit-1",
		[]ReviewFinding{
			{Repo: "org/repo-a", Severity: "P1", Category: "quality", Title: "Should roll back"},
		},
		[]ReviewRepoBatchUpdate{
			{Repo: "org/repo-a", Update: ReviewRepoUpdate{Status: &badStatus}},
		},
		[]string{res.SavedFindings[0].ID},
	)
	if !errors.Is(err, ErrReviewInvalid) {
		t.Fatalf("expected ErrReviewInvalid on bad batch, got %v", err)
	}

	afterFail, err := store.Get("audit-1")
	if err != nil {
		t.Fatalf("Get after failed batch: %v", err)
	}
	if len(afterFail.Findings) != 2 {
		t.Fatalf("failed batch leaked partial writes: findings=%d, want 2", len(afterFail.Findings))
	}
	if afterFail.Findings[0].ID != res.SavedFindings[0].ID {
		t.Fatalf("failed batch deleted existing finding: %+v", afterFail.Findings)
	}

	// Missing delete ID must fail atomically with ErrReviewNotFound.
	_, err = store.BatchRecord(
		"audit-1",
		[]ReviewFinding{{Repo: "org/repo-a", Severity: "P3", Title: "Should not persist"}},
		nil,
		[]string{"f_nonexistent"},
	)
	if !errors.Is(err, ErrReviewNotFound) {
		t.Fatalf("expected ErrReviewNotFound on missing delete ID, got %v", err)
	}
	afterMissing, err := store.Get("audit-1")
	if err != nil {
		t.Fatalf("Get after missing delete: %v", err)
	}
	if len(afterMissing.Findings) != 2 {
		t.Fatalf("missing delete leaked partial finding write: %d", len(afterMissing.Findings))
	}

	// Duplicate explicit finding_id, conflicting delete+upsert, and duplicate repo_updates must be rejected atomically.
	_, err = store.BatchRecord(
		"audit-1",
		[]ReviewFinding{
			{ID: "f_dup", Repo: "org/repo-a", Title: "First"},
			{ID: "f_dup", Repo: "org/repo-a", Title: "Second"},
		},
		nil,
		nil,
	)
	if !errors.Is(err, ErrReviewInvalid) {
		t.Fatalf("expected ErrReviewInvalid on duplicate finding_id, got %v", err)
	}
	_, err = store.BatchRecord(
		"audit-1",
		[]ReviewFinding{{ID: res.SavedFindings[0].ID, Repo: "org/repo-a", Title: "Conflict"}},
		nil,
		[]string{res.SavedFindings[0].ID},
	)
	if !errors.Is(err, ErrReviewInvalid) {
		t.Fatalf("expected ErrReviewInvalid on conflicting delete+upsert, got %v", err)
	}
	_, err = store.BatchRecord(
		"audit-1",
		nil,
		[]ReviewRepoBatchUpdate{
			{Repo: "org/repo-a", Update: ReviewRepoUpdate{Status: &statusReviewed}},
			{Repo: "ORG/REPO-A", Update: ReviewRepoUpdate{Status: &statusReviewed}},
		},
		nil,
	)
	if !errors.Is(err, ErrReviewInvalid) {
		t.Fatalf("expected ErrReviewInvalid on duplicate repo_updates, got %v", err)
	}
}

func TestNotesStoreAppendFindingsBatch(t *testing.T) {
	store, err := NewNotesStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewNotesStore: %v", err)
	}
	goal := "Reduce prompts"
	n, err := store.Set("ws_batch1", NotesUpdate{
		Goal:           &goal,
		AppendFinding:  "f0",
		AppendFindings: []string{"f1", "  ", "f2", "f3"},
	})
	if err != nil {
		t.Fatalf("NotesStore.Set: %v", err)
	}
	if len(n.Findings) != 4 || n.Findings[0] != "f0" || n.Findings[3] != "f3" {
		t.Fatalf("unexpected findings: %v", n.Findings)
	}
}
