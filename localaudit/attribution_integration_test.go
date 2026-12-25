package localaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/dervgen/graft-common/trace"
	"github.com/dervgen/solum/core/redact"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSanitizeAttribution(t *testing.T) {
	t.Run("valid fields normalized", func(t *testing.T) {
		got, dropped := trace.SanitizeAttribution(trace.Attribution{
			ClientSessionID: "  conv_01JXYZ:abc-1.2 ",
			ParentSessionID: "conv_parent",
			SubAgentID:      "sa_rev_01",
			SubAgentRole:    "  Reviewer ",
		}, trace.AttributionMeta)
		if len(dropped) != 0 {
			t.Fatalf("expected no drops, got %v", dropped)
		}
		if got.ClientSessionID != "conv_01JXYZ:abc-1.2" || got.ParentSessionID != "conv_parent" ||
			got.SubAgentID != "sa_rev_01" || got.SubAgentRole != "reviewer" || got.Source != trace.AttributionMeta {
			t.Fatalf("unexpected sanitized attribution: %+v", got)
		}
		if !got.HasParent() || !got.HasSubAgent() {
			t.Fatalf("expected HasParent and HasSubAgent to be true: %+v", got)
		}
	})

	t.Run("drops invalid format, too long, and credential prefixes independently", func(t *testing.T) {
		got, dropped := trace.SanitizeAttribution(trace.Attribution{
			ClientSessionID: "ghp_1234567890abcdef",
			ParentSessionID: "bad value with spaces",
			SubAgentID:      strings.Repeat("a", trace.MaxAttributionIDLen+1),
			SubAgentRole:    "coder",
		}, trace.AttributionArg)
		if got.ClientSessionID != "" || got.ParentSessionID != "" || got.SubAgentID != "" {
			t.Fatalf("expected invalid fields dropped, got %+v", got)
		}
		if got.SubAgentRole != "coder" || got.Source != trace.AttributionArg {
			t.Fatalf("expected valid role retained with source arg, got %+v", got)
		}
		want := map[string]int{"token_prefix": 1, "invalid_format": 1, "too_long": 1}
		for _, r := range dropped {
			want[r]--
		}
		for _, rem := range want {
			if rem != 0 {
				t.Fatalf("unexpected drop reasons %v", dropped)
			}
		}
	})

	t.Run("empty when all dropped", func(t *testing.T) {
		got, dropped := trace.SanitizeAttribution(trace.Attribution{
			ClientSessionID: "gagt1_secret_token",
			SubAgentRole:    "123bad",
		}, trace.AttributionHeader)
		if !got.IsEmpty() || got.Source != "" {
			t.Fatalf("expected empty attribution with blank source, got %+v", got)
		}
		if len(dropped) != 2 {
			t.Fatalf("expected 2 drops, got %v", dropped)
		}
	})
}

func TestAttributionLoggerAndRecorder(t *testing.T) {
	var logBuf bytes.Buffer
	logger := trace.NewLogger(trace.LogConfig{Level: "info", Format: "json"}, &logBuf, redact.NewRedactor(), "test")
	ctx := trace.ContextWithSession(context.Background(), "mcp_transport_1")
	ctx = trace.ContextWithAttribution(ctx, trace.Attribution{
		ClientSessionID: "conv_main_1",
		ParentSessionID: "conv_root",
		SubAgentID:      "sa_1",
		SubAgentRole:    "Planner",
		Source:          trace.AttributionMeta,
	})
	logger.InfoContext(ctx, "hello")

	var logObj map[string]any
	if err := json.Unmarshal(logBuf.Bytes(), &logObj); err != nil {
		t.Fatalf("decode log JSON: %v (%s)", err, logBuf.String())
	}
	if logObj["session_id"] != "mcp_transport_1" ||
		logObj["client_session_id"] != "conv_main_1" ||
		logObj["parent_session_id"] != "conv_root" ||
		logObj["sub_agent_id"] != "sa_1" ||
		logObj["sub_agent_role"] != "planner" ||
		logObj["attribution_source"] != "meta" {
		t.Fatalf("unexpected slog attrs: %+v", logObj)
	}

	dir := t.TempDir()
	now := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	var curNow atomic.Int64
	curNow.Store(now.UnixNano())
	rec, err := NewRecorder(RecorderConfig{
		Dir:         dir,
		Enabled:     true,
		PayloadMode: PayloadMetadata,
		Now:         func() time.Time { return time.Unix(0, curNow.Load()).UTC() },
	})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer rec.Close(context.Background())

	rec.RecordSessionStart(ctx, SessionEvent{
		SessionID:        "mcp_transport_1",
		PrincipalSubject: "oauth:user1",
		ClientName:       "antigravity",
	})
	turn := rec.RecordToolTurn(ctx, ToolTurnInput{
		SessionID:        "mcp_transport_1",
		PrincipalSubject: "oauth:user1",
		ClientName:       "antigravity",
		ToolName:         "read_file",
		Outcome:          "ok",
		ErrorCode:        "E_OK",
		Workspace:        WorkspaceSnapshot{ID: "ws_1", Repo: "demo"},
	})
	if turn.ClientSessionID != "conv_main_1" || turn.ParentSessionID != "conv_root" ||
		turn.SubAgentID != "sa_1" || turn.SubAgentRole != "planner" || turn.AttributionSource != "meta" {
		t.Fatalf("unexpected turn attribution: %+v", turn)
	}

	// Second turn 2h later on a different transport session & workspace stays grouped under explicit client_session_id.
	later := now.Add(2 * time.Hour)
	curNow.Store(later.UnixNano())
	ctx2 := trace.ContextWithAttribution(context.Background(), trace.Attribution{
		ClientSessionID: "conv_main_1",
		SubAgentID:      "sa_2",
		SubAgentRole:    "coder",
		Source:          trace.AttributionMeta,
	})
	rec.RecordToolTurn(ctx2, ToolTurnInput{
		SessionID:        "mcp_transport_2",
		PrincipalSubject: "oauth:user1",
		ClientName:       "antigravity",
		ToolName:         "edit_file",
		Outcome:          "ok",
		ErrorCode:        "E_OK",
		Workspace:        WorkspaceSnapshot{ID: "ws_2", Repo: "demo"},
	})

	if err := rec.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	rep, err := rec.Audit(AuditFilter{Since: 24 * time.Hour})
	if err != nil {
		t.Fatalf("Audit: %v", err)
	}
	if len(rep.PooledSessionGroups) != 1 || rep.PooledSessionGroups[0].SessionGroupSize != 2 {
		t.Fatalf("expected 2 transport sessions unified by explicit client_session_id across >30m gap, got %+v", rep.PooledSessionGroups)
	}

	list, err := rec.ListSessions(SessionFilter{
		SubAgentID:   "sa_2",
		SubAgentRole: "CODER",
	})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if list.Total != 1 || list.Sessions[0].SessionID != "mcp_transport_2" {
		t.Fatalf("unexpected filtered sessions: %+v", list)
	}

	// Transport session carrying multiple sub-agents matches query for the second sub-agent too.
	rec.RecordToolTurn(trace.ContextWithAttribution(context.Background(), trace.Attribution{
		ClientSessionID: "conv_main_1",
		SubAgentID:      "sa_3",
		SubAgentRole:    "tester",
		Source:          trace.AttributionMeta,
	}), ToolTurnInput{
		SessionID:        "mcp_transport_1",
		PrincipalSubject: "oauth:user1",
		ClientName:       "antigravity",
		ToolName:         "run_tests",
		Outcome:          "ok",
		ErrorCode:        "E_OK",
		Workspace:        WorkspaceSnapshot{ID: "ws_1", Repo: "demo"},
	})
	listMulti, err := rec.ListSessions(SessionFilter{SubAgentID: "sa_3", SubAgentRole: "tester"})
	if err != nil {
		t.Fatalf("ListSessions multi: %v", err)
	}
	if listMulti.Total != 1 || listMulti.Sessions[0].SessionID != "mcp_transport_1" {
		t.Fatalf("expected mcp_transport_1 to match secondary sub-agent filter, got %+v", listMulti)
	}

	// End session without attribution in ctx -> still inherits defaultAttr saved at session_start.
	rec.RecordSessionEnd(context.Background(), "mcp_transport_1", "client_delete", false)

	// Stateless call (empty transport SessionID) with explicit ClientSessionID must appear in ListSessions, Summary, Audit, and ExportEval.
	rec.RecordMCPRPC(trace.ContextWithAttribution(context.Background(), trace.Attribution{
		ClientSessionID: "conv_stateless",
		SubAgentRole:    "explorer",
		Source:          trace.AttributionHeader,
	}), MCPRPCEvent{Method: "tools/list", Status: "ok"})
	rec.RecordToolTurn(trace.ContextWithAttribution(context.Background(), trace.Attribution{
		ClientSessionID: "conv_stateless",
		SubAgentID:      "sa_stateless",
		SubAgentRole:    "explorer",
		Source:          trace.AttributionHeader,
	}), ToolTurnInput{
		SessionID:        "",
		PrincipalSubject: "oauth:user2",
		ClientName:       "sdk-client",
		ToolName:         "list_files",
		Outcome:          "ok",
		ErrorCode:        "E_OK",
		Workspace:        WorkspaceSnapshot{ID: "ws_3", Repo: "stateless-repo"},
	})
	rec.RecordOutcome(trace.ContextWithAttribution(context.Background(), trace.Attribution{
		ClientSessionID: "conv_stateless",
		Source:          trace.AttributionHeader,
	}), WorkspaceOutcomeEvent{
		WorkspaceID:   "ws_3",
		OutcomeAction: "pull_apply",
	})
	if err := rec.Flush(context.Background()); err != nil {
		t.Fatalf("Flush stateless: %v", err)
	}

	tl1, ok, err := rec.GetSessionTimeline("mcp_transport_1")
	if err != nil || !ok {
		t.Fatalf("GetSessionTimeline mcp_transport_1 ok=%v err=%v", ok, err)
	}
	var sawEndWithAttr bool
	for _, raw := range tl1.Events {
		var se SessionEvent
		if json.Unmarshal(raw, &se) == nil && se.EventType == EventSessionEnd {
			if se.ClientSessionID == "conv_main_1" && se.ParentSessionID == "conv_root" &&
				se.SubAgentID == "sa_1" && se.SubAgentRole == "planner" && se.AttributionSource == "meta" {
				sawEndWithAttr = true
			}
		}
	}
	if !sawEndWithAttr {
		t.Fatalf("expected session_end event to preserve default attribution from session_start")
	}

	sl, err := rec.ListSessions(SessionFilter{ClientSessionID: "conv_stateless"})
	if err != nil {
		t.Fatalf("ListSessions stateless: %v", err)
	}
	if sl.Total != 1 || sl.Sessions[0].SessionID != "" || sl.Sessions[0].ClientSessionID != "conv_stateless" {
		t.Fatalf("expected stateless session entry preserved, got %+v", sl)
	}

	sum, err := rec.Summary(24*time.Hour, "stateless-repo")
	if err != nil || sum.ToolCallsTotal != 1 || sum.SessionsTotal != 1 {
		t.Fatalf("expected stateless call counted in Summary, got sum=%+v err=%v", sum, err)
	}

	aud, err := rec.Audit(AuditFilter{Since: 24 * time.Hour, ClientSessionID: "conv_stateless", SubAgentRole: "EXPLORER"})
	if err != nil || aud.TotalToolCalls != 1 {
		t.Fatalf("expected AuditFilter by client_session_id+role to match 1 turn, got %+v err=%v", aud, err)
	}

	var evalBuf bytes.Buffer
	exported, err := rec.ExportEvalFiltered(24*time.Hour, "", "ws_3", "stateless-repo", "eval", &evalBuf)
	if err != nil || exported != 1 {
		t.Fatalf("expected 1 stateless eval trajectory exported, got n=%d err=%v", exported, err)
	}
	var traj EvalTrajectory
	if err := json.Unmarshal(evalBuf.Bytes(), &traj); err != nil {
		t.Fatalf("decode EvalTrajectory: %v", err)
	}
	if traj.SessionID != "" || traj.ClientSessionID != "conv_stateless" || len(traj.Outcomes) != 1 {
		t.Fatalf("unexpected stateless EvalTrajectory: %+v", traj)
	}

	// Internal synthetic collector key "cs:<client_session_id>" must not match ExportEvalFiltered sessionFilter.
	evalBuf.Reset()
	exportedSynthetic, err := rec.ExportEvalFiltered(24*time.Hour, "cs:conv_stateless", "", "", "eval", &evalBuf)
	if err != nil || exportedSynthetic != 0 {
		t.Fatalf("expected synthetic cs: key rejected by sessionFilter, got n=%d err=%v", exportedSynthetic, err)
	}
}

func TestSanitizeAttributionSourceAllowlist(t *testing.T) {
	got, dropped := trace.SanitizeAttribution(trace.Attribution{ClientSessionID: "conv_1"}, trace.AttributionSource(" META "))
	if got.Source != trace.AttributionMeta || len(dropped) != 0 {
		t.Fatalf("expected normalized meta source without drops, got %+v dropped=%v", got, dropped)
	}
	for _, bad := range []trace.AttributionSource{"ghp_secret_leak", "bogus\nline", "spoofed"} {
		got, dropped := trace.SanitizeAttribution(trace.Attribution{ClientSessionID: "conv_1"}, bad)
		if got.Source != trace.AttributionNone || len(dropped) != 1 || dropped[0] != "invalid_source" {
			t.Fatalf("expected invalid source %q coerced to none with invalid_source drop, got %+v dropped=%v", bad, got, dropped)
		}
	}
	// trace.ContextWithAttribution also rejects spoofed sources via trace.SanitizeAttribution.
	ctx := trace.ContextWithAttribution(context.Background(), trace.Attribution{
		ClientSessionID: "conv_1",
		Source:          trace.AttributionSource("ghp_bad_source"),
	})
	fromCtx, ok := trace.AttributionFromContext(ctx)
	if !ok || fromCtx.Source != trace.AttributionNone {
		t.Fatalf("expected context source coerced to none, got ok=%v attr=%+v", ok, fromCtx)
	}
}

func TestSanitizeAttributionExtendedCredPrefixes(t *testing.T) {
	cases := []string{
		"glpat-abcdef1234567890",
		"ghr_1234567890abcdef",
		"grftr1_abcdef123456",
		"AKIAIOSFODNN7EXAMPLE",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
		"xoxc-123456-abcdef",
		"xapp-1-abc-def",
	}
	for _, tok := range cases {
		got, dropped := trace.SanitizeAttribution(trace.Attribution{ClientSessionID: tok}, trace.AttributionArg)
		if !got.IsEmpty() || len(dropped) != 1 || dropped[0] != "token_prefix" {
			t.Fatalf("token %q was not rejected as token_prefix: got=%+v dropped=%v", tok, got, dropped)
		}
	}
	// Normal ID starting with "eyj" (lowercase, no dot) should NOT be falsely flagged.
	okAttr, dropped := trace.SanitizeAttribution(trace.Attribution{ClientSessionID: "eyjob_42"}, trace.AttributionMeta)
	if okAttr.ClientSessionID != "eyjob_42" || len(dropped) != 0 {
		t.Fatalf("expected eyjob_42 allowed, got %+v dropped=%v", okAttr, dropped)
	}
}
