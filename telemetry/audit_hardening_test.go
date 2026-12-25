package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewMetricsPreInitializesAllRelayKindsAndAuditDenial(t *testing.T) {
	m := NewMetrics()
	var buf bytes.Buffer
	if err := m.Registry.RenderText(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()

	relayKinds := []string{
		"agent_event", "plugin_event", "call_ack", "call_chunk", "call_result",
		"call_cancel", "approval_decision", "rtc_signal", "diag_result",
		"agent_revoke", "plugin_tools_changed", "mcp_session_revoke", "workspace_hint",
	}
	for _, kind := range relayKinds {
		want := fmt.Sprintf(`graft_agenthub_relay_publish_errors_total{kind="%s"} 0`, kind)
		if !strings.Contains(out, want) {
			t.Errorf("missing pre-initialized relay series %q", want)
		}
	}
	for _, reason := range []string{"oauth_refresh_reuse", "audit_record_error"} {
		want := fmt.Sprintf(`graft_security_denials_total{reason="%s"} 0`, reason)
		if !strings.Contains(out, want) {
			t.Errorf("missing pre-initialized security denial series %q", want)
		}
	}
}

func TestMetricsOverflowCapsDynamicServiceLabels(t *testing.T) {
	m := NewMetrics()

	// Multi-label counter with dynamic service values must remain strictly bounded.
	for i := 0; i < maxMetricSeries+maxOverflowServices+50; i++ {
		svc := fmt.Sprintf("dyn-svc-%d", i)
		m.HTTPRequestsTotal.Inc(svc, "GET", "/health", "200")
		m.HTTPRequestDuration.Observe(0.01, svc, "GET", "/health")
	}
	maxBounded := maxMetricSeries + maxOverflowServices + 1
	if got := len(m.HTTPRequestsTotal.series); got > maxBounded {
		t.Fatalf("HTTPRequestsTotal series unbounded: got %d, want <= %d", got, maxBounded)
	}
	if got := len(m.HTTPRequestDuration.series); got > maxBounded {
		t.Fatalf("HTTPRequestDuration series unbounded: got %d, want <= %d", got, maxBounded)
	}
	// Terminal all-_overflow bucket must exist once dynamic service cap is exceeded.
	if _, ok := m.HTTPRequestsTotal.series[seriesKey([]string{overflowLabel, overflowLabel, overflowLabel, overflowLabel})]; !ok {
		t.Fatal("expected terminal all-_overflow bucket for HTTPRequestsTotal")
	}

	// Single-label service gauge (http_requests_in_flight) must fold directly to _overflow.
	for i := 0; i < maxMetricSeries+50; i++ {
		m.HTTPRequestsInFlight.Set(1, fmt.Sprintf("dyn-svc-%d", i))
	}
	if got := len(m.HTTPRequestsInFlight.series); got != maxMetricSeries+1 {
		t.Fatalf("HTTPRequestsInFlight series = %d, want %d", got, maxMetricSeries+1)
	}
	if _, ok := m.HTTPRequestsInFlight.series[seriesKey([]string{overflowLabel})]; !ok {
		t.Fatal("expected _overflow series for single-label service gauge")
	}

	// Constant service overflowing route cardinality still preserves service="graft" on multi-label vectors.
	m2 := NewMetrics()
	for i := 0; i < maxMetricSeries+20; i++ {
		m2.HTTPRequestsTotal.Inc("graft", "GET", fmt.Sprintf("/r/%d", i), "200")
	}
	if got := len(m2.HTTPRequestsTotal.series); got != maxMetricSeries+1 {
		t.Fatalf("constant-service overflow series = %d, want %d", got, maxMetricSeries+1)
	}
	if _, ok := m2.HTTPRequestsTotal.series[seriesKey([]string{"graft", overflowLabel, overflowLabel, overflowLabel})]; !ok {
		t.Fatal(`expected preserved {service="graft", ...="_overflow"} bucket`)
	}
}

func TestRedactorSensitiveMapKeysAlignedAndPinnedSecretSkipsDynamicFIFO(t *testing.T) {
	keys := []string{
		"xapikey",
		"databaseurl",
		"connectionstring",
		"privatetoken",
		"devicecode",
		"authkey",
		"app_xapikey",
		"primary_databaseurl",
		"tenant_connectionstring",
		"gitlab_privatetoken",
		"oauth_devicecode",
		"mesh_authkey",
	}
	r := NewRedactor()
	for _, k := range keys {
		if !IsSensitiveKey(k) {
			t.Errorf("IsSensitiveKey(%q) = false, want true", k)
		}
		redacted, ok := r.RedactAny(map[string]any{k: "super-sensitive-val"}).(map[string]any)
		if !ok || redacted[k] != redactedMarker {
			t.Errorf("RedactAny did not mask key %q: got %v", k, redacted[k])
		}
	}

	// RegisterSecret on a secret already covered by PinSecret must not push into r.groups
	// or evict existing dynamic secrets.
	pinned := "pinned-bootstrap-secret-value"
	r2 := NewRedactor(pinned)
	firstDynamic := "first-dynamic-secret-000001"
	r2.RegisterSecret(firstDynamic)
	// Fill dynamic FIFO close to capacity without evicting firstDynamic.
	for i := 2; i < 200; i++ {
		r2.RegisterSecret(fmt.Sprintf("dyn-secret-filler-%06d", i))
	}
	groupsBefore := len(r2.groups)
	r2.RegisterSecret(pinned)
	if len(r2.groups) != groupsBefore {
		t.Fatalf("RegisterSecret on pinned secret modified r.groups: before=%d after=%d", groupsBefore, len(r2.groups))
	}
	// Verify pinned and firstDynamic both remain redacted.
	if got := r2.RedactString(pinned); got != redactedMarker {
		t.Fatalf("pinned secret not redacted: %q", got)
	}
	if got := r2.RedactString(firstDynamic); got != redactedMarker {
		t.Fatalf("firstDynamic unexpectedly evicted: %q", got)
	}
}

func TestLoadDatasetSortsEventsByTimestampAndSessionSeq(t *testing.T) {
	dir := t.TempDir()
	t1 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 20, 10, 1, 0, 0, time.UTC)

	// Intentionally write events out of order (including zero TS and tied TS with distinct session_seq).
	lines := []any{
		LLMToolTurn{EventType: EventLLMToolTurn, TS: t2, SessionID: "s1", InteractionID: "ix-3", SessionSeq: 3},
		LLMToolTurn{EventType: EventLLMToolTurn, TS: time.Time{}, SessionID: "s1", InteractionID: "ix-zero", SessionSeq: 1},
		LLMToolTurn{EventType: EventLLMToolTurn, TS: t1, SessionID: "s1", InteractionID: "ix-2", SessionSeq: 2},
		LLMToolTurn{EventType: EventLLMToolTurn, TS: t1, SessionID: "s1", InteractionID: "ix-1", SessionSeq: 1},
	}
	var rawBuf bytes.Buffer
	enc := json.NewEncoder(&rawBuf)
	for _, ev := range lines {
		if err := enc.Encode(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "interactions-2026-12-20.jsonl"), rawBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	rec, err := NewRecorder(RecorderConfig{Enabled: false, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())

	ds, err := rec.loadDataset(time.Time{})
	if err != nil {
		t.Fatalf("loadDataset: %v", err)
	}
	col := ds.sessions["s1"]
	if col == nil {
		t.Fatal("missing session s1 in loaded dataset")
	}
	wantOrder := []string{"ix-1", "ix-2", "ix-3", "ix-zero"}
	if len(col.events) != len(wantOrder) {
		t.Fatalf("got %d events, want %d", len(col.events), len(wantOrder))
	}
	for i, wantID := range wantOrder {
		var probe struct {
			InteractionID string `json:"interaction_id"`
		}
		if err := json.Unmarshal(col.events[i], &probe); err != nil {
			t.Fatal(err)
		}
		if probe.InteractionID != wantID {
			t.Errorf("event[%d] = %q, want %q", i, probe.InteractionID, wantID)
		}
	}
}
