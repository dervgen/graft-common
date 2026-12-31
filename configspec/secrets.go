package configspec

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/dervgen/graft-common/redact"
)

var (
	// ErrSecretPolicyBlocked indicates a patch attempted to carry raw secrets or protected env keys.
	ErrSecretPolicyBlocked = errors.New("configspec: secret material or protected env key blocked")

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
		"ya29.",
		"AGE-SECRET-KEY-1",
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

	secretRedactorOnce sync.Once
	secretRedactorInst *redact.Redactor
	graftPatternRules  []redact.PatternRule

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
)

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

func initSecretRedactor() {
	secretRedactorOnce.Do(func() {
		graftPatternRules = redact.GraftPatternRules()
		secretRedactorInst = redact.NewRedactor()
	})
}

func matchesGraftOrRedactorRule(s string) bool {
	initSecretRedactor()
	for _, rule := range graftPatternRules {
		if rule.Pattern != nil && rule.Pattern.MatchString(s) {
			return true
		}
	}
	if secretRedactorInst == nil {
		return false
	}
	// StripSecretsForPersistence neutralizes URL passwords to "://%5BREDACTED%5D@";
	// ignore that already-redacted userinfo sentinel while still redacting any real secrets elsewhere.
	probe := strings.ReplaceAll(s, "://%5BREDACTED%5D@", "://")
	return secretRedactorInst.RedactString(probe) != probe
}

// ContainsSecretMaterial reports whether s matches known credential token patterns,
// PEM headers, JWTs, Bearer/Basic auth headers, Graft redaction rules, or URLs with embedded passwords.
func ContainsSecretMaterial(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		return true
	}
	if matchesGraftOrRedactorRule(trimmed) {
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
