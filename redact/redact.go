// Package redact binds Graft's domain-specific credential redaction rules onto
// github.com/dervgen/solum/core/redact (zero duplicated redaction engine logic).
package redact

import (
	"log/slog"
	"regexp"

	solumredact "github.com/dervgen/solum/core/redact"
)

const redactedMarker = "[REDACTED]"

// Type aliases mirroring github.com/dervgen/solum/core/redact so downstream
// Graft packages can drop-in replace their redact import without type drift.
type (
	// Redactor aliases solum/core/redact.Redactor.
	Redactor = solumredact.Redactor
	// PatternRule aliases solum/core/redact.PatternRule.
	PatternRule = solumredact.PatternRule
	// RedactingHandler aliases solum/core/redact.RedactingHandler.
	RedactingHandler = solumredact.RedactingHandler
)

var (
	reGraftClientSecret = regexp.MustCompile(`\bgcs_[A-Za-z0-9_]{12,}\b`)
	reGraftAgentToken   = regexp.MustCompile(`\b(?:gagt1|gplg1|gkey1)_[A-Za-z0-9_-]{12,}\b`)
	reGraftAccessToken  = regexp.MustCompile(`\bgrft1\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reGraftRefreshToken = regexp.MustCompile(`\bgrftr1_[A-Za-z0-9_-]{16,}\b`)
	reGraftAuthCode     = regexp.MustCompile(`\b(?:code|rdt)_[a-fA-F0-9]{16,}\b`)
	reGraftOIDCCookie   = regexp.MustCompile(`(?i)\b(graft_oidc_(?:sess|tx)(?:=|%3d))([^;&\s"']+)`)
)

// GraftPatternRules returns a fresh slice containing all 6 Graft-domain secret
// redaction rules:
//  1. gcs_ (Graft OAuth client secrets)
//  2. gagt1_ / gplg1_ / gkey1_ (Graft agent, plugin, and API keys)
//  3. grft1.<payload>.<sig> (Graft signed access tokens)
//  4. grftr1_ (Graft refresh tokens)
//  5. code_ / rdt_ (OAuth authorization codes and redirect tickets)
//  6. graft_oidc_sess= / graft_oidc_tx= (OIDC session and transaction cookies)
func GraftPatternRules() []solumredact.PatternRule {
	return []solumredact.PatternRule{
		{Pattern: reGraftClientSecret, Replacement: "gcs_" + redactedMarker},
		{Pattern: reGraftAgentToken, Replacement: redactedMarker},
		{Pattern: reGraftAccessToken, Replacement: "grft1." + redactedMarker},
		{Pattern: reGraftRefreshToken, Replacement: "grftr1_" + redactedMarker},
		{Pattern: reGraftAuthCode, Replacement: redactedMarker},
		{Pattern: reGraftOIDCCookie, Replacement: "${1}" + redactedMarker},
	}
}

// RegisterGraftPatterns registers all Graft-domain secret redaction patterns on r.
// A nil r is safely ignored.
func RegisterGraftPatterns(r *solumredact.Redactor) {
	if r == nil {
		return
	}
	r.RegisterPatterns(GraftPatternRules()...)
}

// NewRedactor constructs a solum/core/redact.Redactor preloaded with any pinned
// startup secret literals and all Graft-domain secret redaction patterns.
func NewRedactor(secrets ...string) *solumredact.Redactor {
	r := solumredact.NewRedactor(secrets...)
	RegisterGraftPatterns(r)
	return r
}

// NewRedactorWithRules constructs a Redactor preloaded with pinned secrets, all
// Graft-domain patterns, and any additional caller-supplied pattern rules.
func NewRedactorWithRules(secrets []string, extraRules ...solumredact.PatternRule) *solumredact.Redactor {
	r := NewRedactor(secrets...)
	if len(extraRules) > 0 {
		r.RegisterPatterns(extraRules...)
	}
	return r
}

// IsSensitiveKey reports whether a map or log attribute key should always be masked.
func IsSensitiveKey(key string) bool {
	return solumredact.IsSensitiveKey(key)
}

// NewSlogHandler returns a slog.Handler wrapping inner with automatic secret redaction.
// If r is nil, a Graft-configured Redactor is created once and reused across log records.
func NewSlogHandler(inner slog.Handler, r *solumredact.Redactor) slog.Handler {
	if inner == nil {
		return nil
	}
	if r == nil {
		r = NewRedactor()
	}
	return solumredact.NewSlogHandler(inner, r)
}
