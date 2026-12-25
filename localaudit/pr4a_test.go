package localaudit

import (
	"context"
	"github.com/dervgen/graft-common/metrics"
	"github.com/dervgen/graft-common/trace"
	"github.com/dervgen/solum/core/redact"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPR4aOTLPExporterQueueFullNoDeadlock(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	// LIFO defer order: unblock in-flight collector requests BEFORE srv.Close() waits for them.
	defer srv.Close()
	defer close(release)

	m := metrics.NewMetrics()
	exp := trace.NewOTLPExporter(srv.URL, "graft-test", "0.5.0", nil)
	exp.SetDroppedReporter(func(n uint64, reason string) {
		m.OTLPSpansDroppedTotal.Add(n, reason)
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 200; i++ {
					exp.Emit(trace.SpanRecord{
						TraceID:   "0123456789abcdef0123456789abcdef",
						SpanID:    "0123456789abcdef",
						Name:      "test-span",
						StartTime: time.Now(),
						EndTime:   time.Now(),
					})
				}
			}()
		}
		wg.Wait()
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("trace.OTLPExporter.Emit deadlocked when queue saturated")
	}

	if exp.DroppedCount() == 0 {
		t.Fatal("expected dropped spans > 0 when collector blocks and >512 spans are emitted")
	}
	var buf strings.Builder
	if err := m.Registry.RenderText(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `graft_otlp_spans_dropped_total{reason="queue_full"}`) {
		t.Fatalf("expected queue_full drop metric, got:\n%s", buf.String())
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	exp.Close(closeCtx)
}

func TestPR4aRedactQueryAndEnvPrefixedSecrets(t *testing.T) {
	r := redact.NewRedactor()

	plain := r.RedactString("exit code=0 state=running")
	if plain != "exit code=0 state=running" {
		t.Fatalf("plain structured log fields should not be redacted, got %q", plain)
	}

	qs := r.RedactString("https://example.com/cb?code=abc123&state=xyz987&ok=1")
	if strings.Contains(qs, "abc123") || strings.Contains(qs, "xyz987") || !strings.Contains(qs, "ok=1") {
		t.Fatalf("query code/state redaction mismatch: %q", qs)
	}

	envLine := r.RedactString("GRAFT_API_KEY=supersecretvalue123; hmac_secret_b64=deadbeefcafebabe; private_key%3dmyprivkey")
	for _, secret := range []string{"supersecretvalue123", "deadbeefcafebabe", "myprivkey"} {
		if strings.Contains(envLine, secret) {
			t.Fatalf("expected %q to be redacted in %q", secret, envLine)
		}
	}

	m, ok := r.RedactAny(map[string]any{
		"aws_secret_access_key": "AKIA_FAKE_SECRET",
		"hmac_secret_b64":       "BASE64_HMAC_SECRET",
		"safe":                  "ok",
	}).(map[string]any)
	if !ok || m["aws_secret_access_key"] != "[REDACTED]" || m["hmac_secret_b64"] != "[REDACTED]" || m["safe"] != "ok" {
		t.Fatalf("unexpected RedactAny output: %#v", m)
	}
}
