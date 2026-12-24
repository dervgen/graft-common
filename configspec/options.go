package configspec

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// SecretMode controls how detected plaintext credentials are handled during config classification.
type SecretMode string

const (
	// SecretModeBlock rejects patches containing plaintext credentials with ErrSecretPolicyBlocked.
	SecretModeBlock SecretMode = "block"
	// SecretModeWarn allows plaintext credentials transiently while emitting explicit risk warnings.
	// Protected system/loader environment variable overrides remain blocked.
	SecretModeWarn SecretMode = "warn_and_allow"

	// RedactedPlaintextPlaceholder marks stripped secret values persisted outside volatile memory.
	RedactedPlaintextPlaceholder = "[REDACTED:plaintext-supplied]"
)

// SecretFinding records one detected credential finding without ever storing the raw secret value.
type SecretFinding struct {
	Path          string `json:"path"`
	Rule          string `json:"rule"` // secret_key_name | token_prefix | pem | jwt | auth_scheme | url_userinfo | blocked_header
	MaskedPreview string `json:"masked_preview"`
}

// PolicyWarning describes a non-blocking risk notice emitted when a UX-first policy permits a sensitive action.
type PolicyWarning struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"` // high | medium | low
	Category    string `json:"category"` // plaintext_secrets | remote_config_approval | high_risk_confirm | ...
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
	SettingsURL string `json:"settings_url,omitempty"`
}

// ClassifyOptions configures secret handling and Tier-2 auto-approval behavior for ClassifyConfigPatchWithOptions.
type ClassifyOptions struct {
	SecretMode       SecretMode
	AutoApproveTier2 bool
}

// MaskSecretValue returns a non-reversible masked preview of a secret string.
func MaskSecretValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) <= 8 {
		return "****"
	}
	for _, p := range secretValuePrefixes {
		if strings.HasPrefix(s, p) && len(s) > len(p)+4 {
			return p + "****" + s[len(s)-4:]
		}
	}
	return s[:2] + "****" + s[len(s)-4:]
}

// RedactURLUserinfo replaces user:password@ in a URL string while reporting whether credentials were present.
func RedactURLUserinfo(raw string) (redacted string, hadCredentials bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.User == nil {
		if containsURLUserinfo(trimmed) {
			idx := strings.Index(trimmed, "://")
			rest := trimmed[idx+3:]
			if at := strings.LastIndex(rest, "@"); at >= 0 {
				return trimmed[:idx+3] + "[REDACTED]@" + rest[at+1:], true
			}
			return "[REDACTED]", true
		}
		return trimmed, false
	}
	if _, hasPass := u.User.Password(); !hasPass && u.User.Username() == "" {
		return trimmed, false
	}
	cp := *u
	cp.User = url.User("[REDACTED]")
	return cp.String(), true
}

func detectSecretRule(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		return "pem"
	}
	for _, p := range secretValuePrefixes {
		if containsEmbeddedPrefix(trimmed, p) {
			return "token_prefix"
		}
	}
	if containsAuthScheme(trimmed) {
		return "auth_scheme"
	}
	if jwtCompactRe.MatchString(trimmed) {
		return "jwt"
	}
	if containsURLUserinfo(trimmed) {
		return "url_userinfo"
	}
	return ""
}

// InspectSecrets recursively scans patch for credential material (returned as redacted findings)
// separately from protected host/loader env injections (returned as protectedEnvErr, always blocked).
func InspectSecrets(patch map[string]any) (findings []SecretFinding, protectedEnvErr error, err error) {
	norm, nErr := normalizeMap(patch)
	if nErr != nil {
		return nil, nil, nErr
	}
	findings, protectedEnvErr, err = inspectSecretsValue("", norm, 0, nil)
	return findings, protectedEnvErr, err
}

func inspectSecretsValue(path string, v any, depth int, findings []SecretFinding) ([]SecretFinding, error, error) {
	if depth > maxPatchDepth {
		return findings, nil, ErrPatchTooDeep
	}
	switch val := v.(type) {
	case string:
		if rule := detectSecretRule(val); rule != "" {
			preview := MaskSecretValue(val)
			if rule == "url_userinfo" {
				if red, ok := RedactURLUserinfo(val); ok {
					preview = red
				}
			}
			findings = append(findings, SecretFinding{
				Path:          path,
				Rule:          rule,
				MaskedPreview: preview,
			})
		}
		return findings, nil, nil
	case []any:
		for i, item := range val {
			var protErr, err error
			findings, protErr, err = inspectSecretsValue(fmt.Sprintf("%s[%d]", path, i), item, depth+1, findings)
			if err != nil || protErr != nil {
				return findings, protErr, err
			}
		}
		return findings, nil, nil
	case map[string]any:
		for _, k := range sortedKeys(val) {
			child := val[k]
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl == "secret_env" || kl == "secret_header_env" {
				if child == nil {
					continue
				}
				m, ok := child.(map[string]any)
				if !ok {
					return findings, fmt.Errorf("%w: %q must be an object mapping target key to host env var name", ErrSecretPolicyBlocked, childPath), nil
				}
				for _, targetKey := range sortedKeys(m) {
					hostEnvRaw := m[targetKey]
					if kl == "secret_env" {
						if !validEnvKeyRe.MatchString(targetKey) || IsProtectedEnvKey(targetKey) {
							return findings, fmt.Errorf("%w: %s.%s invalid or protected env key", ErrSecretPolicyBlocked, childPath, targetKey), nil
						}
					} else {
						if !validHeaderTokenRe.MatchString(targetKey) || blockedHeaderNames[strings.ToLower(targetKey)] {
							return findings, fmt.Errorf("%w: %s.%s invalid or restricted header name", ErrSecretPolicyBlocked, childPath, targetKey), nil
						}
					}
					if hostEnvRaw == nil {
						continue
					}
					hostEnv, ok := hostEnvRaw.(string)
					if !ok || !validEnvKeyRe.MatchString(hostEnv) {
						return findings, fmt.Errorf("%w: %s.%s must reference a valid host env var name", ErrSecretPolicyBlocked, childPath, targetKey), nil
					}
					if IsProtectedEnvKey(hostEnv) {
						return findings, fmt.Errorf("%w: %s.%s cannot read protected host env var %q", ErrSecretPolicyBlocked, childPath, targetKey, hostEnv), nil
					}
				}
				continue
			}
			if isSecretKeyName(kl) {
				preview := "****"
				if s, ok := child.(string); ok {
					preview = MaskSecretValue(s)
				}
				findings = append(findings, SecretFinding{
					Path:          childPath,
					Rule:          "secret_key_name",
					MaskedPreview: preview,
				})
				continue
			}
			if kl == "env" || kl == "headers" {
				if child == nil {
					continue
				}
				m, ok := child.(map[string]any)
				if !ok {
					var protErr, err error
					findings, protErr, err = inspectSecretsValue(childPath, child, depth+1, findings)
					if err != nil || protErr != nil {
						return findings, protErr, err
					}
					continue
				}
				for _, ek := range sortedKeys(m) {
					ev := m[ek]
					entryPath := childPath + "." + ek
					if kl == "env" {
						if !validEnvKeyRe.MatchString(ek) || IsProtectedEnvKey(ek) {
							return findings, fmt.Errorf("%w: %s invalid or protected env key", ErrSecretPolicyBlocked, entryPath), nil
						}
					} else {
						if !validHeaderTokenRe.MatchString(ek) {
							return findings, fmt.Errorf("%w: %s invalid header name", ErrSecretPolicyBlocked, entryPath), nil
						}
						if blockedHeaderNames[strings.ToLower(ek)] {
							preview := "****"
							if s, ok := ev.(string); ok {
								preview = MaskSecretValue(s)
							}
							findings = append(findings, SecretFinding{
								Path:          entryPath,
								Rule:          "blocked_header",
								MaskedPreview: preview,
							})
							continue
						}
					}
					if isSecretKeyName(ek) {
						preview := "****"
						if s, ok := ev.(string); ok {
							preview = MaskSecretValue(s)
						}
						findings = append(findings, SecretFinding{
							Path:          entryPath,
							Rule:          "secret_key_name",
							MaskedPreview: preview,
						})
						continue
					}
					var protErr, err error
					findings, protErr, err = inspectSecretsValue(entryPath, ev, depth+1, findings)
					if err != nil || protErr != nil {
						return findings, protErr, err
					}
				}
				continue
			}
			var protErr, err error
			findings, protErr, err = inspectSecretsValue(childPath, child, depth+1, findings)
			if err != nil || protErr != nil {
				return findings, protErr, err
			}
		}
		return findings, nil, nil
	default:
		return findings, nil, nil
	}
}

// StripSecretsForPersistence returns a deep copy of patch stripped of secret field names,
// blocked auth headers, and credential-like string values so ValidateNoSecrets passes on the result.
func StripSecretsForPersistence(patch map[string]any) (map[string]any, []SecretFinding, error) {
	norm, err := normalizeMap(patch)
	if err != nil {
		return nil, nil, err
	}
	stripped, findings, err := stripSecretsValue("", norm, 0, nil)
	if err != nil {
		return nil, nil, err
	}
	out, _ := stripped.(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	return out, findings, nil
}

func stripSecretsValue(path string, v any, depth int, findings []SecretFinding) (any, []SecretFinding, error) {
	if depth > maxPatchDepth {
		return nil, findings, ErrPatchTooDeep
	}
	switch val := v.(type) {
	case string:
		if rule := detectSecretRule(val); rule != "" {
			preview := MaskSecretValue(val)
			replacement := RedactedPlaintextPlaceholder
			if rule == "url_userinfo" {
				if red, ok := RedactURLUserinfo(val); ok {
					preview = red
					replacement = red
				}
			}
			findings = append(findings, SecretFinding{
				Path:          path,
				Rule:          rule,
				MaskedPreview: preview,
			})
			return replacement, findings, nil
		}
		return val, findings, nil
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			var err error
			out[i], findings, err = stripSecretsValue(fmt.Sprintf("%s[%d]", path, i), item, depth+1, findings)
			if err != nil {
				return nil, findings, err
			}
		}
		return out, findings, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		for _, k := range sortedKeys(val) {
			child := val[k]
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl == "secret_env" || kl == "secret_header_env" {
				out[k] = child
				continue
			}
			if isSecretKeyName(kl) {
				preview := "****"
				if s, ok := child.(string); ok {
					preview = MaskSecretValue(s)
				}
				findings = append(findings, SecretFinding{
					Path:          childPath,
					Rule:          "secret_key_name",
					MaskedPreview: preview,
				})
				continue
			}
			if kl == "headers" {
				if m, ok := child.(map[string]any); ok {
					hOut := make(map[string]any, len(m))
					for _, ek := range sortedKeys(m) {
						entryPath := childPath + "." + ek
						if blockedHeaderNames[strings.ToLower(ek)] {
							preview := "****"
							if s, ok := m[ek].(string); ok {
								preview = MaskSecretValue(s)
							}
							findings = append(findings, SecretFinding{
								Path:          entryPath,
								Rule:          "blocked_header",
								MaskedPreview: preview,
							})
							continue
						}
						if isSecretKeyName(ek) {
							preview := "****"
							if s, ok := m[ek].(string); ok {
								preview = MaskSecretValue(s)
							}
							findings = append(findings, SecretFinding{
								Path:          entryPath,
								Rule:          "secret_key_name",
								MaskedPreview: preview,
							})
							continue
						}
						var err error
						hOut[ek], findings, err = stripSecretsValue(entryPath, m[ek], depth+1, findings)
						if err != nil {
							return nil, findings, err
						}
					}
					if len(hOut) > 0 {
						out[k] = hOut
					}
					continue
				}
			}
			if kl == "env" {
				if m, ok := child.(map[string]any); ok {
					eOut := make(map[string]any, len(m))
					for _, ek := range sortedKeys(m) {
						entryPath := childPath + "." + ek
						if isSecretKeyName(ek) {
							preview := "****"
							if s, ok := m[ek].(string); ok {
								preview = MaskSecretValue(s)
							}
							findings = append(findings, SecretFinding{
								Path:          entryPath,
								Rule:          "secret_key_name",
								MaskedPreview: preview,
							})
							continue
						}
						var err error
						eOut[ek], findings, err = stripSecretsValue(entryPath, m[ek], depth+1, findings)
						if err != nil {
							return nil, findings, err
						}
					}
					out[k] = eOut
					continue
				}
			}
			var err error
			out[k], findings, err = stripSecretsValue(childPath, child, depth+1, findings)
			if err != nil {
				return nil, findings, err
			}
		}
		return out, findings, nil
	default:
		return val, findings, nil
	}
}

func formatFindingSummary(findings []SecretFinding) string {
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		parts = append(parts, fmt.Sprintf("%s (%s: %s)", f.Path, f.Rule, f.MaskedPreview))
	}
	return strings.Join(parts, ", ")
}

func redactAnyForDiff(diffPath string, v any) any {
	if v == nil {
		return nil
	}
	parts := strings.Split(diffPath, ".")
	leaf := strings.ToLower(strings.TrimSpace(parts[len(parts)-1]))
	if isSecretKeyName(leaf) {
		return RedactedPlaintextPlaceholder
	}
	if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[len(parts)-2]), "headers") && blockedHeaderNames[leaf] {
		return RedactedPlaintextPlaceholder
	}
	redacted, _, err := stripSecretsValue(diffPath, v, 0, nil)
	if err != nil {
		return RedactedPlaintextPlaceholder
	}
	return redacted
}

// ClassifyConfigPatchWithOptions validates a patch according to opts (blocking or warning
// on plaintext credentials, and optionally auto-approving Tier 2 boundary expansions).
// Tier 3 immutable fields and protected host/loader env overrides are always rejected.
func ClassifyConfigPatchWithOptions(base, patch map[string]any, opts ClassifyOptions) PlanResult {
	res := PlanResult{Valid: true}
	if opts.SecretMode == "" {
		opts.SecretMode = SecretModeBlock
	}
	if patch == nil {
		res.Valid = false
		res.Errors = append(res.Errors, "patch must be a JSON object")
		return res
	}
	normPatch, err := normalizeMap(patch)
	if err != nil {
		res.Valid = false
		res.MaxTier = TierImmutable
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	if opts.SecretMode == SecretModeWarn {
		findings, protErr, iErr := inspectSecretsValue("", normPatch, 0, nil)
		if iErr != nil {
			res.Valid = false
			res.MaxTier = TierImmutable
			res.Errors = append(res.Errors, iErr.Error())
			return res
		}
		if protErr != nil {
			res.Valid = false
			res.SecretBlocked = errors.Is(protErr, ErrSecretPolicyBlocked)
			res.MaxTier = TierImmutable
			res.Errors = append(res.Errors, protErr.Error())
			return res
		}
		if len(findings) > 0 {
			res.SecretFindings = findings
			res.Warnings = append(res.Warnings, PolicyWarning{
				Code:        "W_PLAINTEXT_SECRET_TRANSMITTED",
				Severity:    "high",
				Category:    "plaintext_secrets",
				Message:     "Plaintext credential material detected in config patch: " + formatFindingSummary(findings) + ". Allowed under UX-first posture; secret values are stripped before control-plane persistence.",
				Remediation: "Rotate exposed credentials after use and prefer out-of-band setup links or switch to security_first in Console personal settings.",
			})
		}
	} else {
		if err := scanSecretsValue("", normPatch, 0); err != nil {
			res.Valid = false
			res.SecretBlocked = errors.Is(err, ErrSecretPolicyBlocked)
			res.MaxTier = TierImmutable
			res.Errors = append(res.Errors, err.Error())
			return res
		}
	}

	normBase, err := normalizeMap(base)
	if err != nil {
		res.Valid = false
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	mergedRaw, err := mergeRecursive(normBase, normPatch, 0)
	if err != nil {
		res.Valid = false
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	merged, _ := mergedRaw.(map[string]any)
	if merged == nil {
		merged = map[string]any{}
	}
	origBase, err := normalizeMap(base)
	if err != nil {
		res.Valid = false
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	for _, k := range sortedKeys(normPatch) {
		classifyTopKey(k, origBase[k], merged[k], normPatch[k], &res)
	}
	if len(res.SecretFindings) > 0 && len(res.Diff) > 0 {
		for i := range res.Diff {
			res.Diff[i].Before = redactAnyForDiff(res.Diff[i].Path, res.Diff[i].Before)
			res.Diff[i].After = redactAnyForDiff(res.Diff[i].Path, res.Diff[i].After)
		}
	}
	sort.Strings(res.RestartRequiredFields)
	if res.MaxTier == TierExpand {
		if opts.AutoApproveTier2 {
			res.ApprovalRequired = false
			expanded := make([]string, 0, len(res.Diff))
			for _, d := range res.Diff {
				if d.Tier == TierExpand {
					expanded = append(expanded, d.Path)
				}
			}
			res.Warnings = append(res.Warnings, PolicyWarning{
				Code:        "W_TIER2_AUTO_APPLIED",
				Severity:    "medium",
				Category:    "remote_config_approval",
				Message:     "Tier-2 boundary expansion auto-applied under UX-first posture without browser proposal: " + strings.Join(expanded, ", ") + ".",
				Remediation: "Switch remote_config_approval or posture to security_first in Console personal settings to require browser approval.",
			})
		} else {
			res.ApprovalRequired = true
		}
	}
	if res.MaxTier == TierImmutable {
		res.Valid = false
		res.Merged = nil
		return res
	}
	res.Merged = merged
	return res
}
