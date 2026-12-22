package telemetry

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPMiddlewareFlushCustomNormalizerAndPanic(t *testing.T) {
	m := NewMetrics()
	mw := HTTPMiddleware(HTTPOptions{
		BasePath: "/app",
		Metrics:  m,
		RouteNormalizer: func(basePath, rawPath string) string {
			if strings.HasPrefix(rawPath, basePath+"/custom/") {
				return "/custom/{id}"
			}
			return NormalizeRoute(basePath, rawPath)
		},
	})

	sseHandler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("expected ResponseWriter to implement http.Flusher")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: ping\n\n"))
		f.Flush()
	}))
	rec := httptest.NewRecorder()
	sseHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app/custom/123", nil))
	if rec.Code != http.StatusOK || !rec.Flushed || !strings.Contains(rec.Body.String(), "ping") {
		t.Fatalf("SSE flush failed: code=%d flushed=%v body=%q", rec.Code, rec.Flushed, rec.Body.String())
	}

	panicHandler := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	pRec := httptest.NewRecorder()
	panicHandler.ServeHTTP(pRec, httptest.NewRequest(http.MethodGet, "/app/healthz", nil))
	if pRec.Code != http.StatusInternalServerError || !strings.Contains(pRec.Body.String(), "internal_error") {
		t.Fatalf("panic recovery failed: code=%d body=%q", pRec.Code, pRec.Body.String())
	}

	defer func() {
		err, ok := recover().(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("expected http.ErrAbortHandler re-panic, got %v", err)
		}
	}()
	abortHandler := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	abortHandler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/app/healthz", nil))
}

func TestStatusCapturingWriterIgnores1xxInformational(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := &statusCapturingWriter{ResponseWriter: rec, statusCode: http.StatusOK}
	sw.WriteHeader(http.StatusEarlyHints)
	sw.Flush()
	if sw.wroteHeader {
		t.Fatal("expected 103 Early Hints + Flush not to finalize header state")
	}
	sw.WriteHeader(http.StatusCreated)
	if !sw.wroteHeader || sw.statusCode != http.StatusCreated {
		t.Fatalf("expected final status 201, got wrote=%v status=%d", sw.wroteHeader, sw.statusCode)
	}
}

func TestHTTPMiddlewareServiceNameAndAbortMetrics(t *testing.T) {
	m := NewMetrics()
	mw := HTTPMiddleware(HTTPOptions{
		ServiceName: "graft-console",
		Metrics:     m,
	})
	func() {
		defer func() {
			_ = recover()
		}()
		mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	}()
	var buf bytes.Buffer
	if err := m.Registry.RenderText(&buf); err != nil {
		t.Fatalf("RenderText: %v", err)
	}
	rendered := buf.String()
	if !strings.Contains(rendered, `service="graft-console"`) || !strings.Contains(rendered, `status_code="499"`) {
		t.Fatalf("expected custom service label and abort 499 metric in:\n%s", rendered)
	}
}

func TestNormalizeRouteGeneric(t *testing.T) {
	cases := map[string]string{
		"/app":                  "/mcp",
		"/app/mcp":              "/mcp",
		"/app/healthz":          "/healthz",
		"/app/readyz":           "/readyz",
		"/app/metrics":          "/metrics",
		"/app/console":          "/console",
		"/app/console/assets/a": "/console/assets/*",
		"/app/oauth/token":      "/oauth/token",
		"/app/oauth/random":     "/oauth/*",
		"/app/api/v1/foo/bar":   "/api/v1/*",
		"/app/unknown":          "/other",
	}
	for raw, want := range cases {
		if got := NormalizeRoute("/app", raw); got != want {
			t.Errorf("NormalizeRoute(/app, %q) = %q, want %q", raw, got, want)
		}
	}
}
