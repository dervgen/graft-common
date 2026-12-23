// Package configspec provides shared zero-dependency remote agent configuration
// risk-tier classification, RFC 7396 merge patch application, and zero-secret validation
// shared across graft-console and graft-agent.
package configspec

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// RiskTier ranks the security impact of a configuration mutation.
type RiskTier int

const (
	// TierRead represents no effective change (read-only or neutral no-op).
	TierRead RiskTier = 0
	// TierTighten represents monotonic hardening or low-risk operational tuning.
	TierTighten RiskTier = 1
	// TierExpand represents boundary expansion requiring out-of-band human approval.
	TierExpand RiskTier = 2
	// TierImmutable represents hard-locked host-only fields rejected over remote MCP.
	TierImmutable RiskTier = 3
)

const (
	maxPatchDepth = 16
)

var (
	// ErrSecretPolicyBlocked indicates a patch attempted to carry raw secrets or protected env keys.
	ErrSecretPolicyBlocked = errors.New("configspec: secret material or protected env key blocked")
	// ErrPatchTooDeep indicates a JSON merge patch exceeded max nesting depth.
	ErrPatchTooDeep = errors.New("configspec: patch exceeds maximum nesting depth")
	// ErrInvalidPatchValue indicates a patch contained non-finite numbers or ambiguous keys.
	ErrInvalidPatchValue = errors.New("configspec: invalid patch value or ambiguous key")

	validEnvKeyRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	validHeaderTokenRe = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]{1,64}$")
	jwtCompactRe       = regexp.MustCompile(`(^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)

	secretKeyNames = map[string]bool{
		"token":               true,
		"pat":                 true,
		"secret":              true,
		"client_secret":       true,
		"password":            true,
		"passwd":              true,
		"private_key":         true,
		"ssh_key":             true,
		"passphrase":          true,
		"api_key":             true,
		"access_key":          true,
		"access_token":        true,
		"refresh_token":       true,
		"bearer":              true,
		"authorization":       true,
		"proxy_authorization": true,
		"cookie":              true,
		"x_api_key":           true,
		"credentials":         true,
		"credential":          true,
		"adc_json":            true,
		"connection_string":   true,
		"dsn":                 true,
		"sealing_privkey":     true,
		"git_vault_key":       true,
		"encryption_key":      true,
		"master_key":          true,
		"raw_key":             true,
		"jwt":                 true,
	}

	secretKeySuffixes = []string{
		"_token",
		"_secret",
		"_password",
		"_passwd",
		"_api_key",
		"_access_key",
		"_private_key",
		"_client_secret",
		"_webhook_secret",
	}

	blockedHeaderNames = map[string]bool{
		"authorization":       true,
		"proxy-authorization": true,
		"cookie":              true,
		"host":                true,
		"content-length":      true,
		"transfer-encoding":   true,
		"x-api-key":           true,
	}

	secretValuePrefixes = []string{
		"ghp_",
		"gho_",
		"ghu_",
		"ghs_",
		"ghr_",
		"github_pat_",
		"glpat-",
		"gagt1_",
		"gplg1_",
		"gkey1_",
		"grft1.",
		"gcs_",
		"AIza",
		"AKIA",
		"ASIA",
		"sk-ant-",
		"sk-proj-",
		"sk-",
		"hf_",
		"npm_",
		"pypi-",
		"r8_",
		"gsk_",
		"xai-",
		"xapp-",
		"xoxb-",
		"xoxp-",
		"xoxe-",
		"xoxr-",
		"SG.",
	}

	userinfoSchemes = map[string]bool{
		"http": true, "https": true,
		"postgres": true, "postgresql": true,
		"mysql": true, "redis": true, "rediss": true,
		"mongodb": true, "mongodb+srv": true,
		"ssh": true, "git": true,
		"ftp": true, "ftps": true,
		"amqp": true, "amqps": true,
	}

	protectedEnvPrefixes = []string{
		"GRAFT_", "LD_", "DYLD_", "AWS_", "GOOGLE_", "GCP_",
		"GITHUB_", "GITLAB_", "OPENAI_", "ANTHROPIC_", "GEMINI_", "AZURE_", "SSH_",
		"GIT_CONFIG_", "KUBE",
	}

	protectedEnvExact = map[string]bool{
		"PATH": true, "PATHEXT": true, "HOME": true, "USERPROFILE": true,
		"TMP": true, "TEMP": true, "TMPDIR": true, "SYSTEMROOT": true,
		"WINDIR": true, "COMSPEC": true, "LOCALAPPDATA": true, "APPDATA": true,
		"XDG_CACHE_HOME": true, "XDG_RUNTIME_DIR": true, "XDG_CONFIG_HOME": true,
		"DISPLAY": true, "WAYLAND_DISPLAY": true,
		"NODE_OPTIONS": true, "NODE_EXTRA_CA_CERTS": true,
		"PYTHONSTARTUP": true, "PYTHONHOME": true, "PYTHONPATH": true,
		"PERL5OPT": true, "RUBYOPT": true,
		"JAVA_TOOL_OPTIONS": true, "_JAVA_OPTIONS": true, "JDK_JAVA_OPTIONS": true,
		"GOFLAGS": true, "RUSTC_WRAPPER": true, "DOTNET_STARTUP_HOOKS": true,
		"BASH_ENV": true, "ENV": true, "PROMPT_COMMAND": true, "ZDOTDIR": true,
		"IFS": true, "SHELL": true,
		"GIT_SSH_COMMAND": true, "GIT_ASKPASS": true, "GIT_EXEC_PATH": true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
		"KUBECONFIG": true, "DATABASE_URL": true, "PGPASSWORD": true, "MYSQL_PWD": true,
		"NPM_TOKEN": true, "HF_TOKEN": true,
	}

	knownTopKeys = []string{
		"agent_id", "token_file", "console_url", "data_dir", "trusted_policy_pubkeys",
		"auto_update", "auto_start",
		"allow_unsandboxed_exec", "agent_name", "labels", "tags", "max_mode",
		"max_exec_concurrency", "remote_config_max_auto_tier", "allow_remote_view",
		"resources", "logging", "capabilities", "allowed_roots", "allowed_commands",
		"command_profiles", "custom_commands", "projects", "permissions", "plugins",
		"global_rules_path",
	}

	immutableTopKeys = map[string]bool{
		"agent_id":               true,
		"token_file":             true,
		"console_url":            true,
		"data_dir":               true,
		"trusted_policy_pubkeys": true,
		"auto_update":            true,
		"auto_start":             true,
		"allow_unsandboxed_exec": true,
	}
)

// FieldDiff captures one changed configuration field, its risk classification, and reload behavior.
type FieldDiff struct {
	Path            string   `json:"path"`
	Before          any      `json:"before,omitempty"`
	After           any      `json:"after,omitempty"`
	Classification  string   `json:"classification"` // neutral | tighten | expand | immutable
	Tier            RiskTier `json:"tier"`
	RestartRequired bool     `json:"restart_required,omitempty"`
	Enforcement     string   `json:"enforcement,omitempty"`
	Reason          string   `json:"reason,omitempty"`
}

// PlanResult summarizes dry-run validation, risk tiering, and merged configuration state.
type PlanResult struct {
	Valid                 bool           `json:"valid"`
	Errors                []string       `json:"errors,omitempty"`
	SecretBlocked         bool           `json:"secret_blocked,omitempty"`
	Diff                  []FieldDiff    `json:"diff,omitempty"`
	MaxTier               RiskTier       `json:"risk_tier"`
	ApprovalRequired      bool           `json:"approval_required"`
	RestartRequiredFields []string       `json:"restart_required_fields,omitempty"`
	Merged                map[string]any `json:"merged,omitempty"`
}

// IsProtectedEnvKey reports whether envName is blocked from plugin env/secret_env injection.
func IsProtectedEnvKey(envName string) bool {
	k := strings.ToUpper(strings.TrimSpace(envName))
	if k == "" || protectedEnvExact[k] {
		return true
	}
	for _, p := range protectedEnvPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func isSecretKeyName(raw string) bool {
	kl := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "-", "_")
	if secretKeyNames[kl] {
		return true
	}
	for _, suf := range secretKeySuffixes {
		if strings.HasSuffix(kl, suf) {
			return true
		}
	}
	return false
}

func isTokenBoundary(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' ||
		ch == '"' || ch == '\'' || ch == '=' || ch == ':' ||
		ch == ',' || ch == ';' || ch == '&' || ch == '?' ||
		ch == '(' || ch == ')' || ch == '[' || ch == ']' || ch == '{' || ch == '}' || ch == '/'
}

func containsEmbeddedPrefix(s, prefix string) bool {
	start := 0
	for {
		idx := strings.Index(s[start:], prefix)
		if idx < 0 {
			return false
		}
		abs := start + idx
		if abs == 0 || isTokenBoundary(s[abs-1]) {
			after := abs + len(prefix)
			if after < len(s) && !isTokenBoundary(s[after]) {
				return true
			}
		}
		start = abs + len(prefix)
	}
}

func containsAuthScheme(s string) bool {
	lower := strings.ToLower(s)
	for _, scheme := range []string{"bearer ", "basic "} {
		start := 0
		for {
			idx := strings.Index(lower[start:], scheme)
			if idx < 0 {
				break
			}
			abs := start + idx
			if abs == 0 || isTokenBoundary(lower[abs-1]) {
				rest := strings.TrimLeft(s[abs+len(scheme):], " \t")
				tokLen := 0
				for tokLen < len(rest) && !isTokenBoundary(rest[tokLen]) {
					tokLen++
				}
				if tokLen >= 8 {
					return true
				}
			}
			start = abs + len(scheme)
		}
	}
	return false
}

func containsURLUserinfo(s string) bool {
	lower := strings.ToLower(s)
	idx := strings.Index(lower, "://")
	if idx <= 0 {
		return false
	}
	// Walk back to the start of the scheme token.
	schemeStart := idx
	for schemeStart > 0 {
		c := lower[schemeStart-1]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.' {
			schemeStart--
			continue
		}
		break
	}
	scheme := lower[schemeStart:idx]
	if !userinfoSchemes[scheme] {
		return false
	}
	rawURL := s[schemeStart:]
	if end := strings.IndexAny(rawURL, " \t\r\n\"'<>"); end >= 0 {
		rawURL = rawURL[:end]
	}
	if u, err := url.Parse(rawURL); err == nil && u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			return true
		}
	}
	rest := rawURL[len(scheme)+3:]
	if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
		rest = rest[:cut]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		return strings.Contains(rest[:at], ":")
	}
	return false
}

// ContainsSecretMaterial reports whether s matches known credential token patterns,
// PEM headers, JWTs, Bearer/Basic auth headers, or URLs with embedded passwords.
func ContainsSecretMaterial(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		return true
	}
	for _, p := range secretValuePrefixes {
		if containsEmbeddedPrefix(trimmed, p) {
			return true
		}
	}
	if containsAuthScheme(trimmed) {
		return true
	}
	if jwtCompactRe.MatchString(trimmed) {
		return true
	}
	if containsURLUserinfo(trimmed) {
		return true
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

// normalizeValue deep-copies typed Go maps/slices into canonical JSON-like trees while
// enforcing nesting depth, rejecting non-finite numbers, rejecting non-ASCII keys, and
// rejecting case-folded duplicate sibling keys that could shadow fields in encoding/json.
func normalizeValue(v any, depth int) (any, error) {
	if depth > maxPatchDepth {
		return nil, ErrPatchTooDeep
	}
	switch val := v.(type) {
	case nil, bool, string, int, int32, int64, uint, uint32, uint64:
		return val, nil
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return nil, fmt.Errorf("%w: non-finite float64", ErrInvalidPatchValue)
		}
		return val, nil
	case float32:
		if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
			return nil, fmt.Errorf("%w: non-finite float32", ErrInvalidPatchValue)
		}
		return val, nil
	case json.Number:
		f, err := val.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: invalid json.Number %q", ErrInvalidPatchValue, val.String())
		}
		return val, nil
	case []string:
		out := make([]any, len(val))
		for i, s := range val {
			out[i] = s
		}
		return out, nil
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			norm, err := normalizeValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = norm
		}
		return out, nil
	case map[string]string:
		out := make(map[string]any, len(val))
		seenFold := make(map[string]string, len(val))
		for _, k := range sortedStringMapKeys(val) {
			if !isASCII(k) {
				return nil, fmt.Errorf("%w: non-ASCII key %q", ErrInvalidPatchValue, k)
			}
			fl := strings.ToLower(k)
			if prev, dup := seenFold[fl]; dup {
				return nil, fmt.Errorf("%w: ambiguous case-colliding keys %q and %q", ErrInvalidPatchValue, prev, k)
			}
			seenFold[fl] = k
			out[k] = val[k]
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		seenFold := make(map[string]string, len(val))
		for _, k := range sortedKeys(val) {
			if !isASCII(k) {
				return nil, fmt.Errorf("%w: non-ASCII key %q", ErrInvalidPatchValue, k)
			}
			fl := strings.ToLower(k)
			if prev, dup := seenFold[fl]; dup {
				return nil, fmt.Errorf("%w: ambiguous case-colliding keys %q and %q", ErrInvalidPatchValue, prev, k)
			}
			seenFold[fl] = k
			norm, err := normalizeValue(val[k], depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = norm
		}
		return out, nil
	default:
		// Fall back to JSON normalization for typed structs/slices from Go callers.
		raw, err := json.Marshal(val)
		if err != nil {
			return nil, fmt.Errorf("%w: unsupported value type %T", ErrInvalidPatchValue, val)
		}
		var generic any
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		if err := dec.Decode(&generic); err != nil {
			return nil, fmt.Errorf("%w: decode normalized value: %w", ErrInvalidPatchValue, err)
		}
		return normalizeValue(generic, depth)
	}
}

func normalizeMap(in map[string]any) (map[string]any, error) {
	if in == nil {
		return map[string]any{}, nil
	}
	norm, err := normalizeValue(in, 0)
	if err != nil {
		return nil, err
	}
	m, ok := norm.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: expected object", ErrInvalidPatchValue)
	}
	return m, nil
}

// ValidateNoSecrets recursively inspects patch for forbidden secret field names,
// raw token patterns, and protected plugin env overrides.
func ValidateNoSecrets(patch map[string]any) error {
	norm, err := normalizeMap(patch)
	if err != nil {
		return err
	}
	return scanSecretsValue("", norm, 0)
}

func scanSecretsValue(path string, v any, depth int) error {
	if depth > maxPatchDepth {
		return ErrPatchTooDeep
	}
	switch val := v.(type) {
	case string:
		if ContainsSecretMaterial(val) {
			return fmt.Errorf("%w: value at %q resembles credential material", ErrSecretPolicyBlocked, path)
		}
		return nil
	case []any:
		for i, item := range val {
			if err := scanSecretsValue(fmt.Sprintf("%s[%d]", path, i), item, depth+1); err != nil {
				return err
			}
		}
		return nil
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
					return fmt.Errorf("%w: %q must be an object mapping target key to host env var name", ErrSecretPolicyBlocked, childPath)
				}
				for _, targetKey := range sortedKeys(m) {
					hostEnvRaw := m[targetKey]
					if kl == "secret_env" {
						if !validEnvKeyRe.MatchString(targetKey) || IsProtectedEnvKey(targetKey) {
							return fmt.Errorf("%w: %s.%s invalid or protected env key", ErrSecretPolicyBlocked, childPath, targetKey)
						}
					} else {
						if !validHeaderTokenRe.MatchString(targetKey) || blockedHeaderNames[strings.ToLower(targetKey)] {
							return fmt.Errorf("%w: %s.%s invalid or restricted header name", ErrSecretPolicyBlocked, childPath, targetKey)
						}
					}
					if hostEnvRaw == nil {
						continue
					}
					hostEnv, ok := hostEnvRaw.(string)
					if !ok || !validEnvKeyRe.MatchString(hostEnv) {
						return fmt.Errorf("%w: %s.%s must reference a valid host env var name", ErrSecretPolicyBlocked, childPath, targetKey)
					}
					if IsProtectedEnvKey(hostEnv) {
						return fmt.Errorf("%w: %s.%s cannot read protected host env var %q", ErrSecretPolicyBlocked, childPath, targetKey, hostEnv)
					}
				}
				continue
			}
			if isSecretKeyName(kl) {
				return fmt.Errorf("%w: forbidden secret field %q", ErrSecretPolicyBlocked, childPath)
			}
			if kl == "env" || kl == "headers" {
				if child == nil {
					continue
				}
				m, ok := child.(map[string]any)
				if !ok {
					if err := scanSecretsValue(childPath, child, depth+1); err != nil {
						return err
					}
					continue
				}
				for _, ek := range sortedKeys(m) {
					ev := m[ek]
					entryPath := childPath + "." + ek
					if kl == "env" {
						if !validEnvKeyRe.MatchString(ek) || IsProtectedEnvKey(ek) {
							return fmt.Errorf("%w: %s invalid or protected env key", ErrSecretPolicyBlocked, entryPath)
						}
					} else {
						if !validHeaderTokenRe.MatchString(ek) || blockedHeaderNames[strings.ToLower(ek)] {
							return fmt.Errorf("%w: %s invalid or restricted header name", ErrSecretPolicyBlocked, entryPath)
						}
					}
					if isSecretKeyName(ek) {
						return fmt.Errorf("%w: forbidden secret field %q", ErrSecretPolicyBlocked, entryPath)
					}
					if err := scanSecretsValue(entryPath, ev, depth+1); err != nil {
						return err
					}
				}
				continue
			}
			if err := scanSecretsValue(childPath, child, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

// ApplyMergePatch applies an RFC 7396 JSON Merge Patch to a deep copy of base without aliasing patch.
func ApplyMergePatch(base, patch map[string]any) (map[string]any, error) {
	clonedBase, err := normalizeMap(base)
	if err != nil {
		return nil, err
	}
	clonedPatch, err := normalizeMap(patch)
	if err != nil {
		return nil, err
	}
	res, err := mergeRecursive(clonedBase, clonedPatch, 0)
	if err != nil {
		return nil, err
	}
	out, ok := res.(map[string]any)
	if !ok {
		return map[string]any{}, nil
	}
	return out, nil
}

func mergeRecursive(target, patch any, depth int) (any, error) {
	if depth > maxPatchDepth {
		return nil, ErrPatchTooDeep
	}
	pMap, isObj := patch.(map[string]any)
	if !isObj {
		return patch, nil
	}
	tMap, tIsObj := target.(map[string]any)
	if !tIsObj || tMap == nil {
		tMap = make(map[string]any, len(pMap))
	}
	for k, v := range pMap {
		if v == nil {
			delete(tMap, k)
			continue
		}
		next, err := mergeRecursive(tMap[k], v, depth+1)
		if err != nil {
			return nil, err
		}
		tMap[k] = next
	}
	return tMap, nil
}

// ClassifyConfigPatch validates a patch against zero-secret rules, merges it onto base,
// and assigns Tier 0..3 classifications for every changed field.
func ClassifyConfigPatch(base, patch map[string]any) PlanResult {
	res := PlanResult{Valid: true}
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
	if err := scanSecretsValue("", normPatch, 0); err != nil {
		res.Valid = false
		res.SecretBlocked = errors.Is(err, ErrSecretPolicyBlocked)
		res.MaxTier = TierImmutable
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	normBase, err := normalizeMap(base)
	if err != nil {
		res.Valid = false
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	// normBase and normPatch are already deep-copied and normalized.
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
	// Re-normalize base snapshot for diff comparison since mergeRecursive mutated normBase in place.
	origBase, err := normalizeMap(base)
	if err != nil {
		res.Valid = false
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	for _, k := range sortedKeys(normPatch) {
		classifyTopKey(k, origBase[k], merged[k], normPatch[k], &res)
	}
	sort.Strings(res.RestartRequiredFields)
	if res.MaxTier == TierExpand {
		res.ApprovalRequired = true
	}
	if res.MaxTier == TierImmutable {
		res.Valid = false
		res.Merged = nil
		return res
	}
	res.Merged = merged
	return res
}

func addDiff(res *PlanResult, d FieldDiff) {
	if d.Tier > res.MaxTier {
		res.MaxTier = d.Tier
	}
	if d.RestartRequired && !slices.Contains(res.RestartRequiredFields, d.Path) {
		res.RestartRequiredFields = append(res.RestartRequiredFields, d.Path)
	}
	if d.Tier == TierImmutable {
		res.Errors = append(res.Errors, fmt.Sprintf("field %q is immutable over remote MCP: %s", d.Path, d.Reason))
	}
	res.Diff = append(res.Diff, d)
}

func valuesEqual(a, b any) bool {
	af, aNum := toFloat(a)
	bf, bNum := toFloat(b)
	if aNum && bNum {
		return af == bf
	}
	return reflect.DeepEqual(a, b)
}

func classifyTopKey(key string, before, after, rawPatch any, res *PlanResult) {
	// Reject case-variant aliases of known keys (e.g. ALLOW_UNSANDBOXED_EXEC, Token_File)
	// so encoding/json case-insensitive matching cannot bypass TierImmutable/TierExpand.
	if canonical, matched := foldMatchKnownKey(key); matched && canonical != key {
		if immutableTopKeys[canonical] {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "immutable", Tier: TierImmutable,
				Reason: fmt.Sprintf("case-variant alias of immutable field %q", canonical),
			})
			return
		}
		addDiff(res, FieldDiff{
			Path: key, Before: before, After: after,
			Classification: "expand", Tier: TierExpand,
			Reason: fmt.Sprintf("case-variant alias of field %q requires explicit canonical casing", canonical),
		})
		return
	}

	switch key {
	case "agent_id", "token_file", "console_url", "data_dir", "trusted_policy_pubkeys", "auto_update", "auto_start":
		if !valuesEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "immutable", Tier: TierImmutable,
				Reason: "host identity, trust roots, auto-update, and auto-start settings can only be modified locally",
			})
		}
	case "allow_unsandboxed_exec":
		if valuesEqual(before, after) {
			return
		}
		bBool, bOK := before.(bool)
		aBool, aOK := after.(bool)
		if !aOK || (before != nil && !bOK) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "immutable", Tier: TierImmutable,
				Reason: "allow_unsandboxed_exec must be a boolean and cannot be widened or corrupted remotely",
			})
			return
		}
		if aBool && !bBool {
			addDiff(res, FieldDiff{
				Path: key, Before: bBool, After: aBool,
				Classification: "immutable", Tier: TierImmutable,
				Reason: "disabling OS sandboxing cannot be enabled remotely",
			})
		} else if !aBool && bBool {
			addDiff(res, FieldDiff{
				Path: key, Before: bBool, After: aBool,
				Classification: "tighten", Tier: TierTighten, RestartRequired: true,
				Reason: "re-enables sandbox isolation",
			})
		}
	case "agent_name":
		if !valuesEqual(before, after) {
			if s, ok := after.(string); ok && strings.TrimSpace(s) != "" {
				addDiff(res, FieldDiff{
					Path: key, Before: before, After: after,
					Classification: "tighten", Tier: TierTighten,
					Reason: "metadata update",
				})
				return
			}
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "expand", Tier: TierExpand,
				Reason: "agent_name must be a non-empty string",
			})
		}
	case "labels", "tags":
		if !valuesEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "expand", Tier: TierExpand,
				Reason: "labels and tags may affect fleet routing or policy selection",
			})
		}
	case "max_mode":
		classifyMode("max_mode", before, after, res)
	case "max_exec_concurrency":
		classifyNumber("max_exec_concurrency", before, after, true, "enforced", res)
	case "remote_config_max_auto_tier":
		if valuesEqual(before, after) {
			return
		}
		bv, bOK := toFloat(before)
		av, aOK := toFloat(after)
		if bOK && aOK && av == 0 && bv == 1 {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "tighten", Tier: TierTighten,
				Reason: "restricts remote config changes to manual approval",
			})
			return
		}
		addDiff(res, FieldDiff{
			Path: key, Before: before, After: after,
			Classification: "expand", Tier: TierExpand,
			Reason: "altering remote auto-apply tier requires approval",
		})
	case "allow_remote_view":
		classifyBoolTightenOnly(key, before, after, "remote viewer visibility", res)
	case "resources":
		if !requireObjectSection(key, before, after, rawPatch, res) {
			return
		}
		classifyResources(asMap(before), asMap(after), asMap(rawPatch), res)
	case "logging":
		if !requireObjectSection(key, before, after, rawPatch, res) {
			return
		}
		classifyLogging(asMap(before), asMap(after), asMap(rawPatch), res)
	case "capabilities":
		if !requireObjectSection(key, before, after, rawPatch, res) {
			return
		}
		classifyCapabilities(asMap(before), asMap(after), asMap(rawPatch), res)
	case "allowed_roots":
		classifyStringSubset("allowed_roots", before, after, true, "host_path_jail", res)
	case "allowed_commands", "command_profiles":
		classifyStringSubset(key, before, after, false, "enforced", res)
	case "custom_commands":
		classifyCustomCommands(before, after, res)
	case "projects":
		classifyProjects(before, after, res)
	case "permissions":
		classifyPermissions(before, after, res)
	case "plugins":
		if !requireObjectSection(key, before, after, rawPatch, res) {
			return
		}
		classifyPlugins(asMap(before), asMap(after), asMap(rawPatch), res)
	case "global_rules_path":
		if !valuesEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "expand", Tier: TierExpand, RestartRequired: true,
				Reason: "changing global rules source alters agent prompt boundaries",
			})
		}
	default:
		if !valuesEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "expand", Tier: TierExpand,
				Reason: "unknown field requires explicit human approval (fail-closed)",
			})
		}
	}
}

func foldMatchKnownKey(key string) (string, bool) {
	for _, k := range knownTopKeys {
		if strings.EqualFold(k, key) {
			return k, true
		}
	}
	return "", false
}

func requireObjectSection(key string, before, after, rawPatch any, res *PlanResult) bool {
	if _, ok := rawPatch.(map[string]any); ok {
		return true
	}
	if valuesEqual(before, after) {
		return false
	}
	addDiff(res, FieldDiff{
		Path: key, Before: before, After: after,
		Classification: "expand", Tier: TierExpand,
		Reason: "replacing or clearing object section requires approval",
	})
	return false
}

func classifyBoolTightenOnly(path string, before, after any, desc string, res *PlanResult) {
	if valuesEqual(before, after) {
		return
	}
	bBool, bOK := before.(bool)
	aBool, aOK := after.(bool)
	if !aOK || (before != nil && !bOK) {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "non-boolean or cleared " + desc})
		return
	}
	if bBool && !aBool {
		addDiff(res, FieldDiff{Path: path, Before: bBool, After: aBool, Classification: "tighten", Tier: TierTighten, Reason: "disables " + desc})
		return
	}
	addDiff(res, FieldDiff{Path: path, Before: bBool, After: aBool, Classification: "expand", Tier: TierExpand, Reason: "enables " + desc})
}

func modeRank(v any) (int, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	switch s {
	case "read":
		return 1, true
	case "write":
		return 2, true
	case "exec":
		return 3, true
	default:
		return 0, false
	}
}

func classifyMode(path string, before, after any, res *PlanResult) {
	if valuesEqual(before, after) {
		return
	}
	br, bOK := modeRank(before)
	ar, aOK := modeRank(after)
	if !bOK || !aOK {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "mode change requires verification"})
		return
	}
	if ar < br {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, Reason: "lowers execution ceiling"})
		return
	}
	addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "raises execution ceiling"})
}

func toFloat(v any) (float64, bool) {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case float32:
		f = float64(n)
	case int:
		f = float64(n)
	case int32:
		f = float64(n)
	case int64:
		f = float64(n)
	case uint:
		f = float64(n)
	case uint32:
		f = float64(n)
	case uint64:
		f = float64(n)
	case json.Number:
		parsed, err := n.Float64()
		if err != nil {
			return 0, false
		}
		f = parsed
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func classifyNumber(path string, before, after any, restart bool, enforcement string, res *PlanResult) {
	if valuesEqual(before, after) {
		return
	}
	bv, bOK := toFloat(before)
	av, aOK := toFloat(after)
	if bOK && aOK && av > 0 && av < bv {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, RestartRequired: restart, Enforcement: enforcement, Reason: "lowers resource quota"})
		return
	}
	addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, RestartRequired: restart, Enforcement: enforcement, Reason: "raises, clears, or sets non-positive resource quota"})
}

func classifyResources(before, after, rawPatch map[string]any, res *PlanResult) {
	for _, k := range sortedKeys(rawPatch) {
		p := "resources." + k
		switch k {
		case "max_memory_mb":
			classifyNumber(p, before[k], after[k], false, "systemd_run_cgroup_v2_or_advisory", res)
		case "tmpfs_mb":
			classifyNumber(p, before[k], after[k], true, "bwrap_tmpfs", res)
		case "max_disk_gb":
			classifyNumber(p, before[k], after[k], false, "post_command_check", res)
		case "command_timeout_seconds":
			classifyNumber(p, before[k], after[k], false, "enforced", res)
		default:
			if !valuesEqual(before[k], after[k]) {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, Reason: "unknown resource field"})
			}
		}
	}
}

func payloadModeRank(v any) (int, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	switch s {
	case "metadata":
		return 1, true
	case "preview":
		return 2, true
	case "full":
		return 3, true
	default:
		return 0, false
	}
}

func logLevelRank(v any) (int, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	switch s {
	case "error":
		return 1, true
	case "warn", "warning":
		return 2, true
	case "info":
		return 3, true
	case "debug":
		return 4, true
	default:
		return 0, false
	}
}

func classifyLogging(before, after, rawPatch map[string]any, res *PlanResult) {
	for _, k := range sortedKeys(rawPatch) {
		p := "logging." + k
		if valuesEqual(before[k], after[k]) {
			continue
		}
		switch k {
		case "payload_mode":
			br, bOK := payloadModeRank(before[k])
			ar, aOK := payloadModeRank(after[k])
			if bOK && aOK && ar < br {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "tighten", Tier: TierTighten, RestartRequired: true, Reason: "reduces logged payload detail"})
			} else {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "increases or alters logged payload exposure"})
			}
		case "level":
			br, bOK := logLevelRank(before[k])
			ar, aOK := logLevelRank(after[k])
			if bOK && aOK && ar < br {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "tighten", Tier: TierTighten, RestartRequired: true, Reason: "reduces log verbosity"})
			} else {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "raises or alters log verbosity"})
			}
		case "retention_days":
			addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, RestartRequired: false, Reason: "changing audit retention affects history durability and disk usage"})
		case "max_file_mb":
			classifyNumber(p, before[k], after[k], true, "enforced", res)
		default:
			addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "unknown logging field"})
		}
	}
}

func classifyCapabilities(before, after, rawPatch map[string]any, res *PlanResult) {
	for _, k := range sortedKeys(rawPatch) {
		p := "capabilities." + k
		if valuesEqual(before[k], after[k]) {
			continue
		}
		bBool, bOK := before[k].(bool)
		aBool, aOK := after[k].(bool)
		if !aOK || (before[k] != nil && !bOK) {
			addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, Reason: "non-boolean or cleared capability requires approval"})
			continue
		}
		if !aBool && bBool {
			addDiff(res, FieldDiff{Path: p, Before: bBool, After: aBool, Classification: "tighten", Tier: TierTighten, Reason: "disables capability"})
		} else {
			addDiff(res, FieldDiff{Path: p, Before: bBool, After: aBool, Classification: "expand", Tier: TierExpand, Reason: "enables capability"})
		}
	}
}

func parseStrictStringSet(v any) (map[string]bool, bool) {
	if v == nil {
		return nil, false
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]bool, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok || s == "" {
			return nil, false
		}
		out[s] = true
	}
	return out, true
}

func classifyStringSubset(path string, before, after any, restart bool, enforcement string, res *PlanResult) {
	if valuesEqual(before, after) {
		return
	}
	bSet, bOK := parseStrictStringSet(before)
	aSet, aOK := parseStrictStringSet(after)
	if !bOK || !aOK {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, RestartRequired: restart, Enforcement: enforcement, Reason: "clearing or setting non-string-array entries requires approval"})
		return
	}
	if isSubsetOfMapKeys(aSet, bSet) {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, RestartRequired: restart, Enforcement: enforcement, Reason: "only removes existing entries"})
		return
	}
	addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, RestartRequired: restart, Enforcement: enforcement, Reason: "adds new entries"})
}

func extractStrictObjectMap(v any, key string) (map[string]map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]map[string]any, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		s, ok := m[key].(string)
		if !ok || strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
			return nil, false
		}
		if _, dup := out[s]; dup {
			return nil, false
		}
		out[s] = m
	}
	return out, true
}

func isStrictObjectRemoval(before, after any, keyField string) bool {
	bMap, bOK := extractStrictObjectMap(before, keyField)
	aMap, aOK := extractStrictObjectMap(after, keyField)
	if !bOK || !aOK || len(aMap) >= len(bMap) {
		return false
	}
	for k, aObj := range aMap {
		bObj, exists := bMap[k]
		if !exists || !reflect.DeepEqual(bObj, aObj) {
			return false
		}
	}
	return true
}

func classifyCustomCommands(before, after any, res *PlanResult) {
	if valuesEqual(before, after) {
		return
	}
	if isStrictObjectRemoval(before, after, "name") {
		addDiff(res, FieldDiff{Path: "custom_commands", Before: before, After: after, Classification: "tighten", Tier: TierTighten, Reason: "removes custom commands without modifying remaining entries"})
		return
	}
	addDiff(res, FieldDiff{Path: "custom_commands", Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "adds, clears, or modifies custom commands"})
}

func classifyProjects(before, after any, res *PlanResult) {
	if valuesEqual(before, after) {
		return
	}
	if isStrictObjectRemoval(before, after, "alias") {
		addDiff(res, FieldDiff{Path: "projects", Before: before, After: after, Classification: "tighten", Tier: TierTighten, RestartRequired: true, Reason: "removes registered project aliases without modifying remaining entries"})
		return
	}
	addDiff(res, FieldDiff{Path: "projects", Before: before, After: after, Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "adds, clears, or modifies project mounts"})
}

type permEntry struct {
	Action   string
	Resource string
	Effect   string
}

func parsePermEntries(v any) ([]permEntry, bool) {
	if v == nil {
		return nil, true
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]permEntry, 0, len(arr))
	for _, raw := range arr {
		m, ok := raw.(map[string]any)
		if !ok || len(m) != 3 {
			return nil, false
		}
		a, aOK := m["action"].(string)
		r, rOK := m["resource"].(string)
		e, eOK := m["effect"].(string)
		if !aOK || !rOK || !eOK {
			return nil, false
		}
		if a == "" || r == "" || strings.TrimSpace(a) == "" || strings.TrimSpace(r) == "" {
			return nil, false
		}
		if e != "allow" && e != "ask" && e != "deny" {
			return nil, false
		}
		out = append(out, permEntry{Action: a, Resource: r, Effect: e})
	}
	return out, true
}

func classifyPermissions(before, after any, res *PlanResult) {
	if valuesEqual(before, after) {
		return
	}
	bRules, bOK := parsePermEntries(before)
	aRules, aOK := parsePermEntries(after)
	if !bOK || !aOK || after == nil {
		addDiff(res, FieldDiff{Path: "permissions", Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "invalid, cleared, or non-array permission rules"})
		return
	}
	// graft-agent evaluates permission rules last-match-wins, so only preserving the
	// exact prefix and appending strict "deny" rules is monotonically tightening.
	if len(aRules) >= len(bRules) && reflect.DeepEqual(aRules[:len(bRules)], bRules) {
		denyOnly := true
		for _, r := range aRules[len(bRules):] {
			if r.Effect != "deny" {
				denyOnly = false
				break
			}
		}
		if denyOnly {
			addDiff(res, FieldDiff{Path: "permissions", Before: before, After: after, Classification: "tighten", Tier: TierTighten, Reason: "only appends deny rules"})
			return
		}
	}
	addDiff(res, FieldDiff{Path: "permissions", Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "adds allow/ask rules or reorders/removes existing rules"})
}

func tierRank(v any) (int, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	switch s {
	case "A":
		return 1, true
	case "B":
		return 2, true
	case "C":
		return 3, true
	default:
		return 0, false
	}
}

func classifyPlugins(before, after, rawPatch map[string]any, res *PlanResult) {
	for _, id := range sortedKeys(rawPatch) {
		p := "plugins." + id
		bVal := before[id]
		aVal := after[id]
		if aVal == nil {
			if bVal != nil {
				addDiff(res, FieldDiff{Path: p, Before: bVal, After: nil, Classification: "tighten", Tier: TierTighten, RestartRequired: true, Reason: "removes plugin"})
			}
			continue
		}
		aCfg, aOK := aVal.(map[string]any)
		if !aOK {
			addDiff(res, FieldDiff{Path: p, Before: bVal, After: aVal, Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "plugin configuration must be an object"})
			continue
		}
		bCfg, bOK := bVal.(map[string]any)
		if !bOK {
			bCfg = nil
		}
		if valuesEqual(bCfg, aCfg) {
			continue
		}
		bEnabled, _ := bCfg["enabled"].(bool)
		aEnabledRaw, hasEnabled := aCfg["enabled"]
		if hasEnabled {
			aEnabled, ok := aEnabledRaw.(bool)
			if !ok {
				addDiff(res, FieldDiff{Path: p, Before: bCfg, After: aCfg, Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "plugin enabled flag must be boolean"})
				continue
			}
			if !bEnabled && aEnabled {
				addDiff(res, FieldDiff{Path: p, Before: bCfg, After: aCfg, Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "enables plugin"})
				continue
			}
		}
		if onlyTightenOrDisable(bCfg, aCfg) {
			reason := "tightens plugin risk ceiling or tool filters"
			if bEnabled {
				if en, ok := aCfg["enabled"].(bool); ok && !en {
					reason = "disables plugin"
				}
			}
			addDiff(res, FieldDiff{Path: p, Before: bCfg, After: aCfg, Classification: "tighten", Tier: TierTighten, RestartRequired: true, Reason: reason})
			continue
		}
		addDiff(res, FieldDiff{Path: p, Before: bCfg, After: aCfg, Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "modifies plugin command/url/env/tier"})
	}
}

func onlyTightenOrDisable(before, after map[string]any) bool {
	if before == nil {
		return false
	}
	seen := make(map[string]bool, len(before)+len(after))
	for k := range before {
		seen[k] = true
	}
	for k := range after {
		seen[k] = true
	}
	for k := range seen {
		if valuesEqual(before[k], after[k]) {
			continue
		}
		switch k {
		case "enabled":
			a, ok := after[k].(bool)
			if !ok || a {
				return false
			}
		case "max_tier":
			br, bOK := tierRank(before[k])
			ar, aOK := tierRank(after[k])
			if !bOK || !aOK || ar > br {
				return false
			}
		case "max_tools", "timeout_seconds":
			bv, bOK := toFloat(before[k])
			av, aOK := toFloat(after[k])
			if !bOK || !aOK || av <= 0 || av > bv {
				return false
			}
		case "include_tools":
			bSet, bOK := parseStrictStringSet(before[k])
			aSet, aOK := parseStrictStringSet(after[k])
			if !bOK || !aOK || len(bSet) == 0 || len(aSet) == 0 || !isSubsetOfMapKeys(aSet, bSet) {
				return false
			}
		case "exclude_tools":
			bSet, bOK := parseStrictStringSet(before[k])
			if before[k] == nil {
				bSet, bOK = map[string]bool{}, true
			}
			aSet, aOK := parseStrictStringSet(after[k])
			if !bOK || !aOK || !isSubsetOfMapKeys(bSet, aSet) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func sortedKeys(m map[string]any) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isSubsetOfMapKeys(sub, super map[string]bool) bool {
	for k := range sub {
		if !super[k] {
			return false
		}
	}
	return true
}
