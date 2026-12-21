package telemetry

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-common/httpx"
)

// HTTPOptions configures HTTP tracing, RED metrics, panic recovery, and access logging.
type HTTPOptions struct {
	Logger          *slog.Logger
	Metrics         *Metrics
	OTLP            *OTLPExporter
	BasePath        string
	TrustProxies    []*net.IPNet
	RouteNormalizer func(basePath, rawPath string) string
}

type statusCapturingWriter struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int
	wroteHeader  bool
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.statusCode = code
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytesWritten += n
	return n, err
}

func (w *statusCapturingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		w.wroteHeader = true
		f.Flush()
	}
}

func (w *statusCapturingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// HTTPMiddleware wraps next with panic recovery, W3C TraceContext correlation, RED metrics, and structured logging.
func HTTPMiddleware(opts HTTPOptions) func(http.Handler) http.Handler {
	basePath := httpx.NormalizeBasePath(opts.BasePath)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ctx, tc := EnsureTraceContext(r)
			r = r.WithContext(ctx)

			w.Header().Set("X-Trace-Id", tc.TraceID)
			w.Header().Set("X-Request-Id", tc.RequestID)

			normFn := opts.RouteNormalizer
			if normFn == nil {
				normFn = NormalizeRoute
			}
			route := normFn(basePath, r.URL.Path)
			if opts.Metrics != nil {
				opts.Metrics.HTTPRequestsInFlight.Add(1, "graft")
				defer opts.Metrics.HTTPRequestsInFlight.Add(-1, "graft")
			}

			sw := &statusCapturingWriter{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
			}

			defer func() {
				if rec := recover(); rec != nil {
					if errVal, ok := rec.(error); ok && errors.Is(errVal, http.ErrAbortHandler) {
						panic(rec)
					}
					if opts.Metrics != nil {
						opts.Metrics.PanicsTotal.Inc("http")
					}
					if opts.Logger != nil {
						opts.Logger.ErrorContext(ctx, "recovered panic in HTTP handler",
							"panic", rec,
							"method", r.Method,
							"route", route,
							"stack", string(debug.Stack()),
						)
					}
					if !sw.wroteHeader {
						sw.Header().Set("Content-Type", "application/json")
						sw.Header().Set("X-Content-Type-Options", "nosniff")
						sw.Header().Set("Cache-Control", "no-store")
						sw.WriteHeader(http.StatusInternalServerError)
						_ = json.NewEncoder(sw).Encode(map[string]any{
							"code":     "internal_error",
							"error":    "internal_error",
							"message":  "internal server error",
							"trace_id": tc.TraceID,
						})
					}
				}

				end := time.Now()
				dur := end.Sub(start)
				statusStr := strconv.Itoa(sw.statusCode)
				normMethod := NormalizeHTTPMethod(r.Method)
				if opts.Metrics != nil {
					opts.Metrics.HTTPRequestsTotal.Inc("graft", normMethod, route, statusStr)
					opts.Metrics.HTTPRequestDuration.Observe(dur.Seconds(), "graft", normMethod, route)
				}
				if opts.OTLP != nil {
					opts.OTLP.Emit(SpanRecord{
						TraceID:      tc.TraceID,
						SpanID:       tc.SpanID,
						ParentSpanID: tc.ParentSpanID,
						Name:         normMethod + " " + route,
						Kind:         2, // SPAN_KIND_SERVER
						StatusCode:   sw.statusCode,
						StartTime:    start,
						EndTime:      end,
						Attrs: map[string]string{
							"http.method":      normMethod,
							"http.route":       route,
							"http.status_code": statusStr,
						},
					})
				}
				if opts.Logger != nil {
					clientIP := ""
					if ip := ExtractEffectiveIP(r, opts.TrustProxies); ip != nil {
						clientIP = ip.String()
					}
					level := slog.LevelInfo
					switch {
					case route == "/healthz":
						level = slog.LevelDebug
					case sw.statusCode >= 500:
						level = slog.LevelError
					case r.Method == http.MethodGet && route == "/mcp" && sw.statusCode == http.StatusMethodNotAllowed:
						// Streamable HTTP clients probe GET /mcp for optional server-initiated SSE streams;
						// 405 Method Not Allowed with Allow: POST, DELETE is an expected protocol response.
						level = slog.LevelInfo
					case sw.statusCode >= 400:
						level = slog.LevelWarn
					}
					opts.Logger.Log(ctx, level, "http request",
						"method", normMethod,
						"route", route,
						"status", sw.statusCode,
						"duration_ms", dur.Milliseconds(),
						"bytes_out", sw.bytesWritten,
						"client_ip", clientIP,
						"user_agent", truncateToken(r.UserAgent(), 120),
					)
				}
			}()

			next.ServeHTTP(sw, r)
		})
	}
}

// NormalizeHTTPMethod restricts HTTP method metric labels to a bounded set of standard verbs.
func NormalizeHTTPMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

// NormalizeRoute converts common dynamic URL path parameters into bounded template patterns for metrics/logs.
// Service-specific deployments may supply HTTPOptions.RouteNormalizer for finer route labels.
func NormalizeRoute(basePath, rawPath string) string {
	p := rawPath
	if basePath != "" && (p == basePath || strings.HasPrefix(p, basePath+"/")) {
		rest := strings.TrimPrefix(p, basePath)
		if rest == "" || rest == "/" {
			return "/mcp"
		}
		p = rest
	}
	if p == "" {
		return "/other"
	}
	switch {
	case p == "/mcp" || p == "/healthz" || p == "/readyz" || p == "/metrics":
		return p
	case p == "/console":
		return "/console"
	case strings.HasPrefix(p, "/console/"):
		if strings.HasPrefix(p, "/console/assets/") {
			return "/console/assets/*"
		}
		return "/console/*"
	case p == "/oauth/register" || p == "/oauth/authorize" || p == "/oauth/authorize/done" || p == "/oauth/token" || p == "/oauth/revoke":
		return p
	case strings.HasPrefix(p, "/oauth/"):
		return "/oauth/*"
	case strings.HasPrefix(p, "/api/v1/"):
		return "/api/v1/*"
	default:
		return "/other"
	}
}

func truncateToken(s string, maxChars int) string {
	return truncateUTF8Bytes(strings.TrimSpace(s), maxChars)
}
