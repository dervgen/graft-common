package localaudit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestLoadAuditFromDirDetectsPooledSessionPatterns(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	turns := []LLMToolTurn{
		{
			TS:               now.Add(-5 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_1",
			SessionID:        "mcp_a",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "read_file", Args: map[string]any{"path": "rfcs/0125.md"}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{HasMore: true},
		},
		{
			TS:               now.Add(-4 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_2",
			SessionID:        "mcp_b",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "list_files", Args: map[string]any{"path": "."}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{Truncated: true},
		},
		{
			TS:               now.Add(-3 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_3",
			SessionID:        "mcp_b",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "list_files", Args: map[string]any{"path": "."}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{Truncated: true, ArgsPreviewTruncated: true},
		},
		{
			TS:               now.Add(-2 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_4",
			SessionID:        "mcp_c",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "run_command", Args: map[string]any{"argv": []any{"python3", "scripts/check.py"}}},
			Execution:        ExecutionMeta{Outcome: "tool_is_error", ErrorCode: "E_CMD_NONZERO_EXIT", ExitCode: 1, IsError: true},
		},
		{
			TS:               now.Add(-1 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_5",
			SessionID:        "mcp_c",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "edit_file", Args: map[string]any{"path": "rfcs/0158.md"}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
		},
		{
			TS:               now.Add(-30 * time.Second),
			EventType:        EventLLMToolTurn,
			InteractionID:    "ix_6",
			SessionID:        "mcp_a",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_rfc", Repo: "org/meta"},
			Tool:             ToolCallMeta{Name: "github_submit_pr", Action: "submit_pr"},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
		},
	}

	f, err := os.Create(filepath.Join(dir, "interactions-"+now.Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, turn := range turns {
		b, err := json.Marshal(turn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	rep, err := LoadAuditFromDir(dir, AuditFilter{Since: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalSessions != 3 || rep.TotalToolCalls != 6 {
		t.Fatalf("unexpected totals: %+v", rep)
	}
	if len(rep.PooledSessionGroups) != 1 || rep.PooledSessionGroups[0].SessionGroupSize != 3 {
		t.Fatalf("expected 1 pooled group of size 3, got %+v", rep.PooledSessionGroups)
	}
	if rep.PartialReadTotal != 1 || rep.PartialReadUnfollowed != 1 || rep.PartialReadUnfollowedRate != 1 {
		t.Fatalf("unexpected partial read metrics: total=%d unfollowed=%d rate=%v", rep.PartialReadTotal, rep.PartialReadUnfollowed, rep.PartialReadUnfollowedRate)
	}
	if rep.ZeroSearchBeforeSubmitCount != 1 || rep.StaleVerifyBeforeSubmitCount != 1 {
		t.Fatalf("expected zero_search=1 and stale_verify=1, got zero=%d stale=%d", rep.ZeroSearchBeforeSubmitCount, rep.StaleVerifyBeforeSubmitCount)
	}
	if rep.ResponseTruncatedCount != 2 || rep.ArgsPreviewTruncatedCount != 1 || rep.TruncationLoopCount != 1 {
		t.Fatalf("unexpected truncation metrics: resp=%d args=%d loop=%d", rep.ResponseTruncatedCount, rep.ArgsPreviewTruncatedCount, rep.TruncationLoopCount)
	}
	if rep.ErrorsByCode["E_CMD_NONZERO_EXIT"] != 1 {
		t.Fatalf("unexpected errors_by_code: %+v", rep.ErrorsByCode)
	}
	if len(rep.FlaggedSessions) != 1 || !slices.Contains(rep.FlaggedSessions[0].Flags, "stale_verify_before_submit") {
		t.Fatalf("unexpected flagged sessions: %+v", rep.FlaggedSessions)
	}
}

func TestAuditIdleWindowSplittingAndProbeExclusionAndFullRead(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	turns := []LLMToolTurn{
		// Conversation 1 (2h ago): partial read followed by full lines reread.
		{
			TS:               now.Add(-120 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "a_1",
			SessionID:        "s1",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "read_file", Action: "lines", Args: map[string]any{"path": "README.md"}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{HasMore: true},
		},
		{
			TS:               now.Add(-119 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "a_2",
			SessionID:        "s1",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "read_file", Action: "lines", Args: map[string]any{"path": "README.md", "start_line": float64(1)}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
			Signals:          TurnSignals{HasMore: false},
		},
		// Conversation 2 (5m ago, >30m idle gap): edit + python3 -c print probe + submit.
		{
			TS:               now.Add(-5 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "b_1",
			SessionID:        "s2",
			SessionSeq:       1,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "edit_file", Args: map[string]any{"path": "README.md"}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
		},
		{
			TS:               now.Add(-4 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "b_2",
			SessionID:        "s2",
			SessionSeq:       2,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "run_command", Args: map[string]any{"argv": []any{"python3", "-c", "print('ok')"}}},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK", ExitCode: 0, TaskStatus: "completed"},
		},
		{
			TS:               now.Add(-3 * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "b_3",
			SessionID:        "s2",
			SessionSeq:       3,
			PrincipalSubject: "oauth:cl_1",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_reuse", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: "github_submit_pr", Action: "submit_pr"},
			Execution:        ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK"},
		},
	}

	f, err := os.Create(filepath.Join(dir, "interactions-"+now.Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, turn := range turns {
		b, _ := json.Marshal(turn)
		_, _ = f.Write(append(b, '\n'))
	}
	_ = f.Close()

	rep, err := LoadAuditFromDir(dir, AuditFilter{Since: 6 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.PooledSessionGroups) != 0 {
		t.Fatalf("expected >30m idle gap to split unrelated sessions, got %+v", rep.PooledSessionGroups)
	}
	if rep.PartialReadUnfollowed != 0 {
		t.Fatalf("expected full reread (action=lines, has_more=false) to clear partial read, got %d", rep.PartialReadUnfollowed)
	}
	if rep.StaleVerifyBeforeSubmitCount != 1 {
		t.Fatalf("expected python3 -c print probe NOT to clear stale verify, got %d", rep.StaleVerifyBeforeSubmitCount)
	}
}

func TestAuditAndConvergenceRecognizeSemanticExecTools(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	writeTurns := func(turns []LLMToolTurn) string {
		t.Helper()
		dir := t.TempDir()
		f, err := os.Create(filepath.Join(dir, "interactions-"+now.Format("2006-01-02")+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		for _, turn := range turns {
			b, err := json.Marshal(turn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write(append(b, '\n')); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	mkTurn := func(seq int, tool string, args map[string]any, exec ExecutionMeta) LLMToolTurn {
		return LLMToolTurn{
			TS:               now.Add(time.Duration(seq-10) * time.Minute),
			EventType:        EventLLMToolTurn,
			InteractionID:    "sem_" + tool + "_" + time.Duration(seq).String(),
			SessionID:        "sess_sem",
			SessionSeq:       seq,
			PrincipalSubject: "oauth:cl_sem",
			ClientName:       "Gemini",
			Workspace:        WorkspaceSnapshot{ID: "ws_sem", Repo: "org/r"},
			Tool:             ToolCallMeta{Name: tool, Args: args},
			Execution:        exec,
		}
	}

	okExec := ExecutionMeta{Outcome: "ok", ErrorCode: "E_OK", ExitCode: 0, TaskStatus: "completed"}
	failExec := ExecutionMeta{Outcome: "error", ErrorCode: "E_CMD_NONZERO_EXIT", ExitCode: 1, TaskStatus: "completed"}

	// 1. Semantic run_tests clears stale verify after edit_file.
	dir1 := writeTurns([]LLMToolTurn{
		mkTurn(1, "search_text", nil, okExec),
		mkTurn(2, "edit_file", nil, okExec),
		mkTurn(3, "run_tests", nil, okExec),
		mkTurn(4, "github_submit_pr", nil, okExec),
	})
	rep1, err := LoadAuditFromDir(dir1, AuditFilter{Since: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if rep1.StaleVerifyBeforeSubmitCount != 0 {
		t.Fatalf("expected run_tests to clear stale_verify, got %d", rep1.StaleVerifyBeforeSubmitCount)
	}

	// 2. Mutating format_code after run_tests re-triggers stale_verify; check_only=true clears it.
	dir2 := writeTurns([]LLMToolTurn{
		mkTurn(1, "search_text", nil, okExec),
		mkTurn(2, "run_tests", nil, okExec),
		mkTurn(3, "format_code", map[string]any{"check_only": false}, okExec),
		mkTurn(4, "github_submit_pr", nil, okExec),
	})
	rep2, err := LoadAuditFromDir(dir2, AuditFilter{Since: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.StaleVerifyBeforeSubmitCount != 1 {
		t.Fatalf("expected mutating format_code to invalidate verify, got %d", rep2.StaleVerifyBeforeSubmitCount)
	}

	dir3 := writeTurns([]LLMToolTurn{
		mkTurn(1, "search_text", nil, okExec),
		mkTurn(2, "edit_file", nil, okExec),
		mkTurn(3, "format_code", map[string]any{"check_only": true}, okExec),
		mkTurn(4, "github_submit_pr", nil, okExec),
	})
	rep3, err := LoadAuditFromDir(dir3, AuditFilter{Since: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if rep3.StaleVerifyBeforeSubmitCount != 0 {
		t.Fatalf("expected format_code(check_only=true) to clear stale_verify, got %d", rep3.StaleVerifyBeforeSubmitCount)
	}

	// 3. checkTestConverged recognizes run_tests and ssh_run_task.
	if !checkTestConverged([]LLMToolTurn{
		mkTurn(1, "run_tests", nil, failExec),
		mkTurn(2, "edit_file", nil, okExec),
		mkTurn(3, "run_tests", nil, okExec),
	}) {
		t.Fatal("expected checkTestConverged=true for run_tests fail->edit->pass")
	}
	if !checkTestConverged([]LLMToolTurn{
		mkTurn(1, "ssh_run_task", nil, failExec),
		mkTurn(2, "edit_file", nil, okExec),
		mkTurn(3, "ssh_run_task", nil, okExec),
	}) {
		t.Fatal("expected checkTestConverged=true for ssh_run_task fail->edit->pass")
	}
}
