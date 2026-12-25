package metrics

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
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
	if _, ok := m.HTTPRequestsTotal.series[seriesKey([]string{overflowLabel, overflowLabel, overflowLabel, overflowLabel})]; !ok {
		t.Fatal("expected terminal all-_overflow bucket for HTTPRequestsTotal")
	}

	for i := 0; i < maxMetricSeries+50; i++ {
		m.HTTPRequestsInFlight.Set(1, fmt.Sprintf("dyn-svc-%d", i))
	}
	if got := len(m.HTTPRequestsInFlight.series); got != maxMetricSeries+1 {
		t.Fatalf("HTTPRequestsInFlight series = %d, want %d", got, maxMetricSeries+1)
	}
	if _, ok := m.HTTPRequestsInFlight.series[seriesKey([]string{overflowLabel})]; !ok {
		t.Fatal("expected _overflow series for single-label service gauge")
	}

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
