package toolspec

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFailureInfoValidationAndSanitize(t *testing.T) {
	if !IsValidDomain("github") || !IsValidDomain("github:acc_1") || !IsValidDomain("plugin:playwright") {
		t.Fatal("expected valid domains to pass")
	}
	if IsValidDomain("github:") || IsValidDomain("evil:../../x") || IsValidDomain("unknown:a") {
		t.Fatal("expected invalid domains to fail")
	}
	if !IsValidErrorClass(ErrClassRateLimited) || IsValidErrorClass("not_a_class") {
		t.Fatal("unexpected IsValidErrorClass behavior")
	}

	rem := -5
	raw := FailureInfo{
		Domain:          "BOGUS",
		ErrorClass:      "made_up",
		HTTPStatus:      999,
		RetryAfterMS:    -10,
		RateLimitRemain: &rem,
		AgentState:      "INVALID STATE!",
		Hint:            strings.Repeat("a", MaxFailureHintRunes+50) + "\x00\x07",
	}
	got := raw.Sanitize()
	if got.Domain != DomainLocalEnv || got.ErrorClass != ErrClassUnknown {
		t.Fatalf("unexpected sanitized domain/class: %+v", got)
	}
	if got.HTTPStatus != 0 || got.RetryAfterMS != 0 || *got.RateLimitRemain != 0 || got.AgentState != "" {
		t.Fatalf("unexpected sanitized fields: %+v", got)
	}
	if len([]rune(got.Hint)) != MaxFailureHintRunes {
		t.Fatalf("expected hint truncated to %d runes, got %d", MaxFailureHintRunes, len([]rune(got.Hint)))
	}
}

func TestClassifyHTTPFailure(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	reset := strconv.FormatInt(now.Add(5*time.Minute).Unix(), 10)

	f401 := ClassifyHTTPFailure("github:acc1", http.StatusUnauthorized, "", "", "", "bad creds", now)
	if f401.ErrorClass != ErrClassAuthInvalid || f401.Retryable || f401.Domain != DomainGitHub {
		t.Fatalf("401 mismatch: %+v", f401)
	}

	fRL := ClassifyHTTPFailure(DomainGitHub, http.StatusForbidden, "0", "", reset, "rate limit", now)
	if fRL.ErrorClass != ErrClassRateLimited || fRL.Retryable || fRL.RetryAfterMS < 299000 || fRL.RateLimitRemain == nil || *fRL.RateLimitRemain != 0 {
		t.Fatalf("rate limit mismatch: %+v", fRL)
	}

	fSSO := ClassifyHTTPFailure(DomainGitHub, http.StatusForbidden, "4999", "", "", "Resource protected by organization SAML enforcement", now)
	if fSSO.ErrorClass != ErrClassPermissionDenied || !strings.Contains(fSSO.Hint, "SAML/SSO") {
		t.Fatalf("sso mismatch: %+v", fSSO)
	}

	f429 := ClassifyHTTPFailure(DomainGitLab, http.StatusTooManyRequests, "", "12", "", "", now)
	if f429.ErrorClass != ErrClassRateLimited || f429.RetryAfterMS != 12000 {
		t.Fatalf("429 mismatch: %+v", f429)
	}

	f503 := ClassifyHTTPFailure(DomainGitHub, http.StatusServiceUnavailable, "", "", "", "", now)
	if f503.ErrorClass != ErrClassUpstream5xx || !f503.Retryable {
		t.Fatalf("503 mismatch: %+v", f503)
	}

	fPortal := ClassifyHTTPFailure(DomainConsoleHTTP, http.StatusOK, "", "", "", "<!DOCTYPE html><html>login</html>", now)
	if fPortal.ErrorClass != ErrClassCaptivePortal || fPortal.Retryable {
		t.Fatalf("captive portal mismatch: %+v", fPortal)
	}
}

func TestClassifyHTTPFailure_Client4xxNotDependencyOutage_NEG05802(t *testing.T) {
	now := time.Date(2027, 1, 1, 8, 45, 31, 0, time.UTC)

	for _, status := range []int{http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusConflict, http.StatusGone, http.StatusUnprocessableEntity} {
		got := ClassifyHTTPFailure(DomainGitHub, status, "28", "", "", "validation failed", now)
		if got.ErrorClass != ErrClassInvalidRequest {
			t.Fatalf("HTTP %d ErrorClass = %q, want %q", status, got.ErrorClass, ErrClassInvalidRequest)
		}
		if got.Retryable {
			t.Fatalf("HTTP %d Retryable = true, want false", status)
		}
		if got.IsDependencyOutage() {
			t.Fatalf("HTTP %d IsDependencyOutage() = true, want false", status)
		}
		if got.RateLimitRemain == nil || *got.RateLimitRemain != 28 {
			t.Fatalf("HTTP %d RateLimitRemain = %v, want 28", status, got.RateLimitRemain)
		}
	}

	// GitHub secondary rate limit (403 with Retry-After or secondary rate limit body) must classify as rate_limited, not permission_denied.
	gotSecRL := ClassifyHTTPFailure(DomainGitHub, http.StatusForbidden, "4990", "60", "", "You have exceeded a secondary rate limit", now)
	if gotSecRL.ErrorClass != ErrClassRateLimited || gotSecRL.RetryAfterMS != 60_000 || !gotSecRL.IsDependencyOutage() {
		t.Fatalf("HTTP 403 secondary rate limit mismatch: %+v", gotSecRL)
	}
	gotCF522 := ClassifyHTTPFailure(DomainGitHub, 522, "", "", "", "origin timed out", now)
	if gotCF522.ErrorClass != ErrClassUpstream5xx || !gotCF522.Retryable || !gotCF522.IsDependencyOutage() {
		t.Fatalf("HTTP 522 mismatch: %+v", gotCF522)
	}
	for _, transportErr := range []error{
		errors.New("write tcp: broken pipe"),
		errors.New("http2: client connection lost"),
	} {
		got := ClassifyTransportError(DomainGitHub, transportErr)
		if got.ErrorClass != ErrClassNetworkUnreachable || !got.IsDependencyOutage() {
			t.Fatalf("transport error %v mismatch: %+v", transportErr, got)
		}
	}

	got404 := ClassifyHTTPFailure(DomainGitHub, http.StatusNotFound, "4999", "", "", "not found", now)
	if got404.ErrorClass != ErrClassNotFound || got404.IsDependencyOutage() {
		t.Fatalf("HTTP 404 mismatch: %+v", got404)
	}

	outageStatuses := []struct {
		status    int
		remaining string
		body      string
		wantClass string
	}{
		{http.StatusUnauthorized, "", "bad credentials", ErrClassAuthInvalid},
		{http.StatusForbidden, "4999", "forbidden", ErrClassPermissionDenied},
		{http.StatusForbidden, "0", "rate limit exceeded", ErrClassRateLimited},
		{http.StatusProxyAuthRequired, "", "proxy auth", ErrClassProxyError},
		{http.StatusTooManyRequests, "0", "too many requests", ErrClassRateLimited},
		{http.StatusInternalServerError, "", "internal error", ErrClassUpstream5xx},
		{http.StatusBadGateway, "", "bad gateway", ErrClassUpstream5xx},
		{http.StatusServiceUnavailable, "", "unavailable", ErrClassUpstream5xx},
		{http.StatusGatewayTimeout, "", "timeout", ErrClassUpstream5xx},
		{http.StatusOK, "", "<!doctype html><html>captive portal</html>", ErrClassCaptivePortal},
	}
	for _, tc := range outageStatuses {
		got := ClassifyHTTPFailure(DomainGitHub, tc.status, tc.remaining, "", "", tc.body, now)
		if got.ErrorClass != tc.wantClass {
			t.Fatalf("HTTP %d ErrorClass = %q, want %q", tc.status, got.ErrorClass, tc.wantClass)
		}
		if !got.IsDependencyOutage() {
			t.Fatalf("HTTP %d (%s) IsDependencyOutage() = false, want true", tc.status, got.ErrorClass)
		}
	}

	for _, err := range []error{
		context.DeadlineExceeded,
		x509.UnknownAuthorityError{},
		errors.New("dial tcp: lookup api.github.com: no such host"),
	} {
		got := ClassifyTransportError(DomainGitHub, err)
		if !got.IsDependencyOutage() {
			t.Fatalf("transport error %v (%s) IsDependencyOutage() = false, want true", err, got.ErrorClass)
		}
	}
}

func TestClassifyTransportAndGitStderr(t *testing.T) {
	if got := ClassifyTransportError(DomainGitHub, context.DeadlineExceeded); got.ErrorClass != ErrClassTimeout || !got.Retryable {
		t.Fatalf("timeout mismatch: %+v", got)
	}
	if got := ClassifyTransportError(DomainGitHub, x509.UnknownAuthorityError{}); got.ErrorClass != ErrClassTLSError || got.Retryable {
		t.Fatalf("tls mismatch: %+v", got)
	}
	if got := ClassifyTransportError(DomainGitHub, errors.New("dial tcp: lookup api.github.com: no such host")); got.ErrorClass != ErrClassNetworkUnreachable || !got.Retryable {
		t.Fatalf("dns mismatch: %+v", got)
	}

	gitCases := []struct {
		stderr      string
		wantClass   string
		wantHintSub string
		wantRetry   bool
	}{
		{"fatal: Authentication failed for 'https://github.com/a/b.git/'", ErrClassAuthInvalid, "", false},
		{"remote: Write access to repository not granted.", ErrClassPermissionDenied, "", false},
		{"remote: Repository not found.", ErrClassNotFound, "", false},
		{"fatal: unable to access 'https://github.com/a/b.git/': Could not resolve host: github.com", ErrClassNetworkUnreachable, "", true},
		{"fatal: unable to access 'https://github.com/a/b.git/': SSL certificate problem: unable to get local issuer certificate", ErrClassTLSError, "", false},
		{"fatal: unable to access 'https://github.com/a/b.git/': SSL certificate problem: certificate has expired", ErrClassTLSError, "", false},
		{"fatal: unable to access 'https://github.com/a/b.git/': x509: certificate signed by unknown authority", ErrClassTLSError, "", false},
		{"fatal: unable to access 'https://github.com/a/b.git/': server certificate verify failed", ErrClassTLSError, "", false},
		{"fatal: unable to access 'https://github.com/a/b.git/': GnuTLS recv error (-110): The TLS connection was non-properly terminated.", ErrClassNetworkUnreachable, "TLS connection was reset", true},
		{"error: RPC failed; curl 56 GnuTLS recv error (-110): The TLS connection was non-properly terminated.\nfatal: expected flush after ref listing", ErrClassNetworkUnreachable, "TLS connection was reset", true},
		{"fatal: unable to access 'https://github.com/a/b.git/': LibreSSL SSL_connect: SSL_ERROR_SYSCALL in connection to github.com:443", ErrClassNetworkUnreachable, "TLS connection was reset", true},
		{"error: RPC failed; curl 56 OpenSSL SSL_read: Connection reset by peer, errno 104\nfatal: the remote end hung up unexpectedly", ErrClassNetworkUnreachable, "TLS connection was reset", true},
		{"fatal: early EOF\nfatal: index-pack failed", ErrClassNetworkUnreachable, "TLS connection was reset", true},
		{"fatal: unexpected EOF while reading sideband packet", ErrClassNetworkUnreachable, "TLS connection was reset", true},
		{"error: The requested URL returned error: 503", ErrClassUpstream5xx, "", true},
		{"fatal: HTTP error 429 rate limit exceeded", ErrClassRateLimited, "", false},
	}
	for _, tc := range gitCases {
		got := ClassifyGitStderr(DomainGitHub, tc.stderr)
		if got.ErrorClass != tc.wantClass || got.Retryable != tc.wantRetry {
			t.Errorf("ClassifyGitStderr(%q) = (%s, retry=%v), want (%s, retry=%v)", tc.stderr, got.ErrorClass, got.Retryable, tc.wantClass, tc.wantRetry)
		}
		if tc.wantHintSub != "" && !strings.Contains(got.Hint, tc.wantHintSub) {
			t.Errorf("ClassifyGitStderr(%q).Hint = %q, want substring %q", tc.stderr, got.Hint, tc.wantHintSub)
		}
	}
}

func TestCaptureCrashFingerprintAndStrictReadOnly(t *testing.T) {
	fp := CaptureCrashFingerprint(errors.New("runtime error: invalid memory address or nil pointer dereference"), debug.Stack(), nil)
	if fp.ErrorType != "nil_pointer" {
		t.Fatalf("expected nil_pointer, got %q", fp.ErrorType)
	}
	if len(fp.TopFrames) == 0 || len(fp.TopFrames) > MaxCrashFrames {
		t.Fatalf("unexpected frame count: %d", len(fp.TopFrames))
	}
	for _, frame := range fp.TopFrames {
		if strings.Contains(frame, "\\") || strings.Contains(frame, "/Users/") || strings.Contains(frame, "C:/") {
			t.Fatalf("frame leaked full host path: %q", frame)
		}
	}

	// Strict read-only must include read_file/list_agents/get_agent_diagnostics
	// and strictly EXCLUDE init_workspace_env and mutating tools.
	if !IsStrictReadOnlyByName("read_file") || !IsStrictReadOnlyByName("list_agents") || !IsStrictReadOnlyByName("get_agent_diagnostics") {
		t.Fatal("expected read-only tools to return true")
	}
	for _, mutating := range []string{"init_workspace_env", "edit_file", "run_command", "github_submit_pr", "github_merge_pr", "select_agent", "unknown_tool"} {
		if IsStrictReadOnlyByName(mutating) {
			t.Errorf("IsStrictReadOnlyByName(%q) = true, want false", mutating)
		}
	}
}
