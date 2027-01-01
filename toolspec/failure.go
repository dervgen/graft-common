package toolspec

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Controlled dependency domain identifiers for structured FailureInfo and DependencyHealth.
const (
	DomainConsoleSSE  = "console_sse"
	DomainConsoleHTTP = "console_http"
	DomainGitHub      = "github"
	DomainGitLab      = "gitlab"
	DomainSSH         = "ssh"
	DomainColab       = "colab"
	DomainPlugin      = "plugin"
	DomainWorker      = "worker"
	DomainLocalEnv    = "local_env"
)

// Controlled error classification values emitted in FailureInfo and incident records.
const (
	ErrClassAuthInvalid        = "auth_invalid"
	ErrClassRateLimited        = "rate_limited"
	ErrClassPermissionDenied   = "permission_denied"
	ErrClassInvalidRequest     = "invalid_request"
	ErrClassNotFound           = "not_found"
	ErrClassProxyError         = "proxy_error"
	ErrClassCaptivePortal      = "captive_portal"
	ErrClassNetworkUnreachable = "network_unreachable"
	ErrClassTLSError           = "tls_error"
	ErrClassTimeout            = "timeout"
	ErrClassUpstream5xx        = "upstream_5xx"
	ErrClassHostPolicyBlocked  = "host_policy_blocked"
	ErrClassWorkerCrashed      = "worker_crashed"
	ErrClassWorkerRestarting   = "worker_restarting"
	ErrClassWorkerHang         = "worker_hang"
	ErrClassWorkerCrashLoop    = "worker_crash_loop"
	ErrClassQuotaExceeded      = "quota_exceeded"
	ErrClassPaused             = "paused"
	ErrClassPendingApproval    = "pending_approval"
	ErrClassInternalPanic      = "internal_panic"
	ErrClassUnknown            = "unknown"
)

// MaxFailureHintRunes bounds deterministic FailureInfo.Hint length.
const MaxFailureHintRunes = 256

// MaxCrashFrames bounds frames preserved in a sanitized CrashFingerprint.
const MaxCrashFrames = 8

var (
	domainSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,47}$`)

	validDomains = map[string]bool{
		DomainConsoleSSE:  true,
		DomainConsoleHTTP: true,
		DomainGitHub:      true,
		DomainGitLab:      true,
		DomainSSH:         true,
		DomainColab:       true,
		DomainPlugin:      true,
		DomainWorker:      true,
		DomainLocalEnv:    true,
	}

	validErrorClasses = map[string]bool{
		ErrClassAuthInvalid:        true,
		ErrClassRateLimited:        true,
		ErrClassPermissionDenied:   true,
		ErrClassInvalidRequest:     true,
		ErrClassNotFound:           true,
		ErrClassProxyError:         true,
		ErrClassCaptivePortal:      true,
		ErrClassNetworkUnreachable: true,
		ErrClassTLSError:           true,
		ErrClassTimeout:            true,
		ErrClassUpstream5xx:        true,
		ErrClassHostPolicyBlocked:  true,
		ErrClassWorkerCrashed:      true,
		ErrClassWorkerRestarting:   true,
		ErrClassWorkerHang:         true,
		ErrClassWorkerCrashLoop:    true,
		ErrClassQuotaExceeded:      true,
		ErrClassPaused:             true,
		ErrClassPendingApproval:    true,
		ErrClassInternalPanic:      true,
		ErrClassUnknown:            true,
	}

	defaultCatalogOnce sync.Once
	defaultReadOnlyMap map[string]bool
)

// FailureInfo provides orthogonal, redacted external-dependency and runtime failure diagnostics.
// Callers must still enforce read-only constraints before retrying even when Retryable is true.
type FailureInfo struct {
	RateLimitRemain *int   `json:"rate_limit_remain,omitempty"`
	Domain          string `json:"domain"`
	ErrorClass      string `json:"error_class"`
	AgentState      string `json:"agent_state,omitempty"`
	Hint            string `json:"hint,omitempty"`
	HTTPStatus      int    `json:"http_status,omitempty"`
	RetryAfterMS    int64  `json:"retry_after_ms,omitempty"`
	Retryable       bool   `json:"retryable"`
}

// CrashFingerprint carries a bounded, path-scrubbed summary of a recovered panic.
// It never records local variable values, request arguments, or full host paths.
type CrashFingerprint struct {
	ErrorType string   `json:"error_type"`
	TopFrames []string `json:"top_frames,omitempty"`
}

// IsValidDomain reports whether domain is a recognized dependency domain or scoped key
// (e.g. "github", "github:acc_1", "gitlab:work", "plugin:playwright").
func IsValidDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	if validDomains[d] {
		return true
	}
	base, suffix, ok := strings.Cut(d, ":")
	if !ok || suffix == "" || !domainSlugRe.MatchString(suffix) {
		return false
	}
	switch base {
	case DomainGitHub, DomainGitLab, DomainPlugin, DomainSSH, DomainColab:
		return true
	default:
		return false
	}
}

// IsValidErrorClass reports whether cls is a recognized ErrorClass constant.
func IsValidErrorClass(cls string) bool {
	return validErrorClasses[strings.ToLower(strings.TrimSpace(cls))]
}

// BaseDomain extracts the low-cardinality base domain prefix (e.g. "github:acc_1" -> "github").
func BaseDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	if base, _, ok := strings.Cut(d, ":"); ok && validDomains[base] {
		return base
	}
	if validDomains[d] {
		return d
	}
	return DomainLocalEnv
}

// Sanitize normalizes, bounds, and validates FailureInfo before persistence or wire emission.
func (f FailureInfo) Sanitize() FailureInfo {
	out := f
	d := strings.ToLower(strings.TrimSpace(f.Domain))
	if !IsValidDomain(d) {
		d = DomainLocalEnv
	}
	out.Domain = d
	cls := strings.ToLower(strings.TrimSpace(f.ErrorClass))
	if !IsValidErrorClass(cls) {
		cls = ErrClassUnknown
	}
	out.ErrorClass = cls
	if out.HTTPStatus < 100 || out.HTTPStatus > 599 {
		out.HTTPStatus = 0
	}
	if out.RetryAfterMS < 0 {
		out.RetryAfterMS = 0
	}
	if out.RetryAfterMS > int64(24*time.Hour/time.Millisecond) {
		out.RetryAfterMS = int64(24 * time.Hour / time.Millisecond)
	}
	if out.RateLimitRemain != nil {
		v := max(0, *out.RateLimitRemain)
		out.RateLimitRemain = &v
	}
	out.AgentState = sanitizeSingleToken(out.AgentState, 32)
	out.Hint = truncateRunesClean(out.Hint, MaxFailureHintRunes)
	return out
}

func sanitizeSingleToken(raw string, maxLen int) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > maxLen || !domainSlugRe.MatchString(s) {
		return ""
	}
	return s
}

func truncateRunesClean(raw string, maxRunes int) string {
	if raw == "" || maxRunes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxRunes*4))
	count := 0
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			if r == '\n' || r == '\t' || r == '\r' {
				b.WriteByte(' ')
				count++
			}
		} else {
			b.WriteRune(r)
			count++
		}
		if count >= maxRunes {
			break
		}
	}
	res := strings.TrimSpace(b.String())
	if !utf8.ValidString(res) {
		return ""
	}
	return res
}

// ParseRetryAfterMS parses Retry-After (seconds or HTTP-date) or unix X-RateLimit-Reset header values.
func ParseRetryAfterMS(retryAfter, rateLimitReset string, now time.Time) int64 {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ra := strings.TrimSpace(retryAfter); ra != "" {
		if secs, err := strconv.ParseInt(ra, 10, 64); err == nil && secs > 0 {
			return min(secs*1000, int64(24*time.Hour/time.Millisecond))
		}
		if when, err := http.ParseTime(ra); err == nil {
			if d := when.Sub(now); d > 0 {
				return min(d.Milliseconds(), int64(24*time.Hour/time.Millisecond))
			}
		}
	}
	if reset := strings.TrimSpace(rateLimitReset); reset != "" {
		if epoch, err := strconv.ParseInt(reset, 10, 64); err == nil && epoch > 0 {
			if d := time.Unix(epoch, 0).UTC().Sub(now.UTC()); d > 0 {
				return min(d.Milliseconds(), int64(24*time.Hour/time.Millisecond))
			}
		}
	}
	return 0
}

// ClassifyHTTPFailure maps an outbound HTTP status and rate-limit headers into a structured FailureInfo.
// It never copies raw response bodies into Hint.
func ClassifyHTTPFailure(domain string, status int, rateLimitRemaining, retryAfter, rateLimitReset, bodySnippet string, now time.Time) FailureInfo {
	base := BaseDomain(domain)
	f := FailureInfo{
		Domain:     base,
		HTTPStatus: status,
		ErrorClass: ErrClassUnknown,
	}
	var remPtr *int
	if trimmed := strings.TrimSpace(rateLimitRemaining); trimmed != "" {
		if n, err := strconv.Atoi(trimmed); err == nil && n >= 0 {
			remPtr = &n
			f.RateLimitRemain = remPtr
		}
	}
	lowerBody := strings.ToLower(bodySnippet)

	switch {
	case status == http.StatusUnauthorized:
		f.ErrorClass = ErrClassAuthInvalid
		f.Retryable = false
		f.Hint = base + " credential was rejected (HTTP 401); rotate or re-enter the token"
	case status == http.StatusTooManyRequests ||
		(status == http.StatusForbidden && ((remPtr != nil && *remPtr == 0) ||
			strings.TrimSpace(retryAfter) != "" ||
			strings.Contains(lowerBody, "secondary rate limit") ||
			strings.Contains(lowerBody, "abuse detection"))):
		f.ErrorClass = ErrClassRateLimited
		f.Retryable = false
		f.RetryAfterMS = ParseRetryAfterMS(retryAfter, rateLimitReset, now)
		f.Hint = base + " API rate limit reached; wait until reset before retrying"
	case status == http.StatusForbidden:
		f.ErrorClass = ErrClassPermissionDenied
		f.Retryable = false
		if strings.Contains(lowerBody, "saml") || strings.Contains(lowerBody, "sso") {
			f.Hint = base + " rejected access (HTTP 403): token may require organization SAML/SSO authorization"
		} else {
			f.Hint = base + " denied access (HTTP 403); verify token scopes and repository allowlist"
		}
	case status == http.StatusNotFound:
		f.ErrorClass = ErrClassNotFound
		f.Retryable = false
		f.Hint = base + " returned 404; verify the resource exists and the credential can read private repositories"
	case status == http.StatusProxyAuthRequired:
		f.ErrorClass = ErrClassProxyError
		f.Retryable = false
		f.Hint = "outbound HTTP proxy rejected authentication (HTTP 407); check proxy configuration"
	case status >= http.StatusBadRequest && status <= 499:
		f.ErrorClass = ErrClassInvalidRequest
		f.Retryable = false
		f.Hint = base + " rejected the request (HTTP " + strconv.Itoa(status) + "); check parameters, repository state, or validation constraints"
	case status >= http.StatusInternalServerError && status <= 599:
		f.ErrorClass = ErrClassUpstream5xx
		f.Retryable = true
		f.Hint = base + " returned a transient server error; safe read-only operations may retry with backoff"
	case status == http.StatusOK && (strings.Contains(lowerBody, "<!doctype html") || strings.Contains(lowerBody, "<html")):
		f.ErrorClass = ErrClassCaptivePortal
		f.Retryable = false
		f.Hint = "received unexpected HTML interception page (possible captive portal or proxy block)"
	default:
		f.Hint = base + " returned an unexpected HTTP status"
	}
	return f.Sanitize()
}

// IsDependencyOutage reports whether the failure represents an external dependency,
// credential, rate-limit, proxy, or transport outage that should degrade dependency
// health tracking. Client-side business errors (HTTP 400/404/409/422) return false.
func (f FailureInfo) IsDependencyOutage() bool {
	switch strings.ToLower(strings.TrimSpace(f.ErrorClass)) {
	case ErrClassAuthInvalid,
		ErrClassPermissionDenied,
		ErrClassRateLimited,
		ErrClassProxyError,
		ErrClassCaptivePortal,
		ErrClassNetworkUnreachable,
		ErrClassTLSError,
		ErrClassTimeout,
		ErrClassUpstream5xx:
		return true
	case ErrClassInvalidRequest,
		ErrClassNotFound,
		ErrClassHostPolicyBlocked,
		ErrClassQuotaExceeded,
		ErrClassPaused,
		ErrClassPendingApproval:
		return false
	}
	switch f.HTTPStatus {
	case http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusProxyAuthRequired,
		http.StatusTooManyRequests:
		return true
	case http.StatusBadRequest,
		http.StatusNotFound,
		http.StatusConflict,
		http.StatusUnprocessableEntity:
		return false
	}
	return f.HTTPStatus >= http.StatusInternalServerError && f.HTTPStatus <= 599
}

// ClassifyTransportError maps a Go HTTP/net/TLS error into a structured FailureInfo.
func ClassifyTransportError(domain string, err error) FailureInfo {
	base := BaseDomain(domain)
	f := FailureInfo{
		Domain:     base,
		ErrorClass: ErrClassUnknown,
	}
	if err == nil {
		return f
	}
	var x509Unknown x509.UnknownAuthorityError
	var x509Host x509.HostnameError
	var x509Invalid x509.CertificateInvalidError
	var netErr net.Error
	lower := strings.ToLower(err.Error())

	switch {
	case errors.Is(err, context.DeadlineExceeded):
		f.ErrorClass = ErrClassTimeout
		f.Retryable = true
		f.Hint = base + " request timed out; check latency or upstream availability"
	case errors.As(err, &x509Unknown), errors.As(err, &x509Host), errors.As(err, &x509Invalid),
		strings.Contains(lower, "tls:"), strings.Contains(lower, "x509:"):
		f.ErrorClass = ErrClassTLSError
		f.Retryable = false
		f.Hint = base + " TLS verification failed; check system clock skew, proxy interception, or custom CA bundle"
	case strings.Contains(lower, "captive portal"):
		f.ErrorClass = ErrClassCaptivePortal
		f.Retryable = false
		f.Hint = "network returned a captive portal page instead of the target service"
	case strings.Contains(lower, "proxyconnect") || strings.Contains(lower, "proxy authentication"):
		f.ErrorClass = ErrClassProxyError
		f.Retryable = false
		f.Hint = "outbound proxy connection failed; inspect HTTP_PROXY/HTTPS_PROXY/NO_PROXY settings"
	case errors.As(err, &netErr) && netErr.Timeout():
		f.ErrorClass = ErrClassTimeout
		f.Retryable = true
		f.Hint = base + " network request timed out"
	default:
		if strings.Contains(lower, "no such host") ||
			strings.Contains(lower, "connection refused") ||
			strings.Contains(lower, "network is unreachable") ||
			strings.Contains(lower, "host is unreachable") ||
			strings.Contains(lower, "eof") ||
			strings.Contains(lower, "connection reset") ||
			strings.Contains(lower, "broken pipe") ||
			strings.Contains(lower, "client connection lost") {
			f.ErrorClass = ErrClassNetworkUnreachable
			f.Retryable = true
			f.Hint = base + " is unreachable from this machine; check network, VPN, or firewall rules"
		} else {
			f.Hint = base + " transport error occurred"
		}
	}
	return f.Sanitize()
}

// ClassifyGitStderr classifies sanitized git CLI stderr into a structured FailureInfo.
func ClassifyGitStderr(domain, raw string) FailureInfo {
	base := BaseDomain(domain)
	lower := strings.ToLower(raw)
	f := FailureInfo{
		Domain:     base,
		ErrorClass: ErrClassUnknown,
	}
	switch {
	case strings.Contains(lower, "protected branch"):
		f.ErrorClass = ErrClassHostPolicyBlocked
		f.Retryable = false
		f.Hint = "push blocked by protected branch policy"
	case strings.Contains(lower, "authentication failed") ||
		strings.Contains(lower, "invalid username or token") ||
		strings.Contains(lower, "could not read username") ||
		strings.Contains(lower, "returned error: 401"):
		f.ErrorClass = ErrClassAuthInvalid
		f.HTTPStatus = http.StatusUnauthorized
		f.Retryable = false
		f.Hint = base + " git authentication failed; rotate or re-enter the PAT"
	case strings.Contains(lower, "returned error: 429") || strings.Contains(lower, "rate limit"):
		f.ErrorClass = ErrClassRateLimited
		f.HTTPStatus = http.StatusTooManyRequests
		f.Retryable = false
		f.Hint = base + " git rate limit reached; wait before retrying"
	case strings.Contains(lower, "saml") || strings.Contains(lower, "sso") ||
		strings.Contains(lower, "write access to repository not granted") ||
		strings.Contains(lower, "permission to") && strings.Contains(lower, "denied") ||
		strings.Contains(lower, "returned error: 403"):
		f.ErrorClass = ErrClassPermissionDenied
		f.HTTPStatus = http.StatusForbidden
		f.Retryable = false
		f.Hint = base + " denied git access (403/SSO); verify PAT scopes and organization SSO authorization"
	case strings.Contains(lower, "repository not found") || strings.Contains(lower, "returned error: 404"):
		f.ErrorClass = ErrClassNotFound
		f.HTTPStatus = http.StatusNotFound
		f.Retryable = false
		f.Hint = base + " repository not found or token lacks read permission"
	case strings.Contains(lower, "returned error: 407") || strings.Contains(lower, "proxy authentication"):
		f.ErrorClass = ErrClassProxyError
		f.HTTPStatus = http.StatusProxyAuthRequired
		f.Retryable = false
		f.Hint = "proxy rejected git request (HTTP 407)"
	case strings.Contains(lower, "ssl certificate problem") || strings.Contains(lower, "x509:") || strings.Contains(lower, "certificate verify failed"):
		f.ErrorClass = ErrClassTLSError
		f.Retryable = false
		f.Hint = base + " git TLS certificate check failed; inspect system clock or CA certificates"
	case strings.Contains(lower, "gnutls recv error") ||
		strings.Contains(lower, "tls connection was non-properly terminated") ||
		strings.Contains(lower, "ssl_error_syscall") ||
		strings.Contains(lower, "unexpected eof while reading") ||
		strings.Contains(lower, "early eof") ||
		strings.Contains(lower, "the remote end hung up unexpectedly") ||
		strings.Contains(lower, "connection reset by peer") ||
		strings.Contains(lower, "curl 56"):
		f.ErrorClass = ErrClassNetworkUnreachable
		f.Retryable = true
		f.Hint = base + " git TLS connection was reset mid-transfer (transient network or proxy interruption); retry or check proxy/MTU settings"
	case strings.Contains(lower, "could not resolve host") ||
		strings.Contains(lower, "failed to connect") ||
		strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "network is unreachable") ||
		strings.Contains(lower, "unable to access"):
		if strings.Contains(lower, "timed out") {
			f.ErrorClass = ErrClassTimeout
			f.Retryable = true
			f.Hint = base + " git operation timed out"
		} else {
			f.ErrorClass = ErrClassNetworkUnreachable
			f.Retryable = true
			f.Hint = base + " is unreachable over git HTTPS; check network, proxy, or firewall"
		}
	case strings.Contains(lower, "timed out"):
		f.ErrorClass = ErrClassTimeout
		f.Retryable = true
		f.Hint = base + " git operation timed out"
	case strings.Contains(lower, "returned error: 500") ||
		strings.Contains(lower, "returned error: 502") ||
		strings.Contains(lower, "returned error: 503") ||
		strings.Contains(lower, "returned error: 504"):
		f.ErrorClass = ErrClassUpstream5xx
		f.Retryable = true
		f.Hint = base + " git endpoint returned a transient 5xx error"
	default:
		f.Hint = base + " git operation failed"
	}
	return f.Sanitize()
}

// CaptureCrashFingerprint extracts a privacy-safe panic type and top frames without leaking
// panic payload values, local variables, or absolute host paths.
func CaptureCrashFingerprint(panicVal any, stack []byte, scrub func(string) string) CrashFingerprint {
	errType := classifyPanicType(panicVal)
	frames := SanitizeCrashFrames(stack, scrub)
	return CrashFingerprint{
		ErrorType: errType,
		TopFrames: frames,
	}
}

func classifyPanicType(panicVal any) string {
	if panicVal == nil {
		return "panic"
	}
	if err, ok := panicVal.(error); ok {
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "nil pointer dereference"):
			return "nil_pointer"
		case strings.Contains(msg, "index out of range"):
			return "index_out_of_range"
		case strings.Contains(msg, "slice bounds out of range"):
			return "slice_bounds"
		case strings.Contains(msg, "interface conversion"):
			return "type_assertion"
		case strings.Contains(msg, "concurrent map"):
			return "concurrent_map"
		case strings.Contains(msg, "assignment to entry in nil map"):
			return "nil_map_write"
		case strings.Contains(msg, "divide by zero"):
			return "divide_by_zero"
		case strings.Contains(msg, "send on closed channel"):
			return "closed_channel_send"
		case strings.Contains(msg, "close of closed channel"):
			return "double_close_channel"
		case strings.HasPrefix(msg, "runtime error:"):
			return "runtime_error"
		}
	}
	return "panic"
}

// SanitizeCrashFrames parses a runtime/debug.Stack() byte slice and returns at most MaxCrashFrames
// scrubbed frames formatted as "<pkg.Func> (<basename>:<line>)".
func SanitizeCrashFrames(stack []byte, scrub func(string) string) []string {
	lines := strings.Split(string(stack), "\n")
	var out []string
	for i := 0; i+1 < len(lines) && len(out) < MaxCrashFrames; i++ {
		fnLine := strings.TrimSpace(lines[i])
		locLine := strings.TrimSpace(lines[i+1])
		if fnLine == "" || strings.HasPrefix(fnLine, "goroutine ") || strings.HasPrefix(fnLine, "created by ") {
			continue
		}
		if !strings.Contains(locLine, ".go:") {
			continue
		}
		i++
		// Drop arguments in function signature (e.g. "pkg.Foo(0x1, 0x2)" -> "pkg.Foo").
		if idx := strings.IndexByte(fnLine, '('); idx > 0 {
			fnLine = fnLine[:idx]
		}
		// Keep only trailing package/function name without full module path if very long.
		if slash := strings.LastIndexByte(fnLine, '/'); slash >= 0 && slash+1 < len(fnLine) {
			fnLine = fnLine[slash+1:]
		}
		if strings.HasPrefix(fnLine, "debug.Stack") || strings.HasPrefix(fnLine, "toolspec.CaptureCrashFingerprint") {
			continue
		}
		locPart := locLine
		if sp := strings.IndexByte(locPart, ' '); sp > 0 {
			locPart = locPart[:sp]
		}
		base := filepath.Base(strings.ReplaceAll(locPart, "\\", "/"))
		frame := truncateRunesClean(fnLine+" ("+base+")", 120)
		if scrub != nil {
			frame = scrub(frame)
		}
		if frame != "" {
			out = append(out, frame)
		}
	}
	return out
}

// IsStrictReadOnlyTool reports whether toolName inside specs is explicitly marked read-only
// and non-destructive. Unlike IsIdempotentTool, it excludes mutating tools such as init_workspace_env.
func IsStrictReadOnlyTool(specs []ToolSpec, toolName string) bool {
	target := strings.TrimSpace(toolName)
	for _, spec := range specs {
		if spec.Name != target {
			continue
		}
		if spec.Annotations.ReadOnlyHint == nil || !*spec.Annotations.ReadOnlyHint {
			return false
		}
		if spec.Annotations.DestructiveHint != nil && *spec.Annotations.DestructiveHint {
			return false
		}
		return true
	}
	return false
}

// IsStrictReadOnlyByName checks DefaultCatalog() (plus read-only routing tools list_agents and
// get_agent_diagnostics) using strict ReadOnlyHint && !DestructiveHint semantics.
func IsStrictReadOnlyByName(toolName string) bool {
	defaultCatalogOnce.Do(func() {
		cat := DefaultCatalog()
		m := make(map[string]bool, len(cat)+2)
		for _, spec := range cat {
			m[spec.Name] = IsStrictReadOnlyTool(cat, spec.Name)
		}
		m["list_agents"] = true
		m["get_agent_diagnostics"] = true
		defaultReadOnlyMap = m
	})
	return defaultReadOnlyMap[strings.TrimSpace(toolName)]
}
