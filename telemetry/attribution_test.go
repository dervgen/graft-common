package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSanitizeAttribution(t *testing.T) {
	t.Run("valid fields normalized", func(t *testing.T) {
		got, dropped := SanitizeAttribution(Attribution{
			ClientSessionID: "  conv_01JXYZ:abc-1.2 ",
			ParentSessionID: "conv_parent",
			SubAgentID:      "sa_rev_01",
			SubAgentRole:    "  Reviewer ",
		}, AttributionMeta)
		if len(dropped) != 0 {
			t.Fatalf("expected no drops, got %v", dropped)
		}
		if got.ClientSessionID != "conv_01JXYZ:abc-1.2" || got.ParentSessionID != "conv_parent" ||
			got.SubAgentID != "sa_rev_01" || got.SubAgentRole != "reviewer" || got.Source != AttributionMeta {
			t.Fatalf("unexpected sanitized attribution: %+v", got)
		}
		if !got.HasParent() || !got.HasSubAgent() {
			t.Fatalf("expected HasParent and HasSubAgent to be true: %+v", got)
		}
	})

	t.Run("drops invalid format, too long, and credential prefixes independently", func(t *testing.T) {
		got, dropped := SanitizeAttribution(Attribution{
			ClientSessionID: "ghp_1234567890abcdef",
			ParentSessionID: "bad value with spaces",
			SubAgentID:      strings.Repeat("a", maxAttributionIDLen+1),
			SubAgentRole:    "coder",
		}, AttributionArg)
		if got.ClientSessionID != "" || got.ParentSessionID != "" || got.SubAgentID != "" {
			t.Fatalf("expected invalid fields dropped, got %+v", got)
		}
		if got.SubAgentRole != "coder" || got.Source != AttributionArg {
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
		got, dropped := SanitizeAttribution(Attribution{
			ClientSessionID: "gagt1_secret_token",
			SubAgentRole:    "123bad",
		}, AttributionHeader)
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
	logger := NewLogger(LogConfig{Level: "info", Format: "json"}, &logBuf, NewRedactor(), "test")
	ctx := ContextWithSession(context.Background(), "mcp_transport_1")
	ctx = ContextWithAttribution(ctx, Attribution{
		ClientSessionID: "conv_main_1",
		ParentSessionID: "conv_root",
		SubAgentID:      "sa_1",
		SubAgentRole:    "Planner",
		Source:          AttributionMeta,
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
	ctx2 := ContextWithAttribution(context.Background(), Attribution{
		ClientSessionID: "conv_main_1",
		SubAgentID:      "sa_2",
		SubAgentRole:    "coder",
		Source:          AttributionMeta,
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
	rec.RecordToolTurn(ContextWithAttribution(context.Background(), Attribution{
		ClientSessionID: "conv_main_1",
		SubAgentID:      "sa_3",
		SubAgentRole:    "tester",
		Source:          AttributionMeta,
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
}
