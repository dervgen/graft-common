package workspace

import (
	"bytes"
	"net/url"
	"path"
	"path/filepath"
	"strings"
)

// maxSanitizedNpmrcBytes caps the size of a workspace .npmrc read for sandbox sanitization.
const maxSanitizedNpmrcBytes = 64 * 1024

// safeNpmrcKeys is a strict allowlist of non-secret npm/pnpm/yarn project configuration
// keys that may be projected read-only into an isolated sandbox. Credential, auth, and
// certificate keys are never included.
var safeNpmrcKeys = map[string]bool{
	"audit":                           true,
	"auto-install-peers":              true,
	"child-concurrency":               true,
	"color":                           true,
	"dedupe-peer-dependents":          true,
	"enable-pre-post-scripts":         true,
	"engine-strict":                   true,
	"fetch-retries":                   true,
	"fetch-timeout":                   true,
	"frozen-lockfile":                 true,
	"fund":                            true,
	"hoist":                           true,
	"hoist-pattern":                   true,
	"hoist-pattern[]":                 true,
	"ignore-scripts":                  true,
	"inject-workspace-packages":       true,
	"legacy-peer-deps":                true,
	"link-workspace-packages":         true,
	"loglevel":                        true,
	"manage-package-manager-versions": true,
	"modules-dir":                     true,
	"network-concurrency":             true,
	"node-linker":                     true,
	"node-version":                    true,
	"offline":                         true,
	"package-manager-strict":          true,
	"package-manager-strict-version":  true,
	"prefer-offline":                  true,
	"prefer-workspace-packages":       true,
	"progress":                        true,
	"public-hoist-pattern":            true,
	"public-hoist-pattern[]":          true,
	"recursive-install":               true,
	"registry":                        true,
	"resolution-mode":                 true,
	"save-exact":                      true,
	"save-prefix":                     true,
	"save-workspace-protocol":         true,
	"shamefully-hoist":                true,
	"shared-workspace-lockfile":       true,
	"shell-emulator":                  true,
	"side-effects-cache":              true,
	"store-dir":                       true,
	"strict-peer-dependencies":        true,
	"use-node-version":                true,
	"verify-store-integrity":          true,
	"virtual-store-dir":               true,
}

// IsNpmrcFilename reports whether the path's base filename is ".npmrc" (case-insensitive).
func IsNpmrcFilename(p string) bool {
	return strings.EqualFold(path.Base(filepath.ToSlash(p)), ".npmrc")
}

// SanitizeNpmrcContent filters raw .npmrc bytes through a strict allowlist of non-secret
// project configuration keys so monorepo settings (e.g. node-linker, shamefully-hoist,
// auto-install-peers, scoped registries without credentials) work inside bwrap sandboxes
// while guaranteed-stripping auth tokens, passwords, certificates, and env-var expansions.
// Returns the sanitized LF-delimited bytes and the count of stripped non-comment directives.
func SanitizeNpmrcContent(raw []byte) ([]byte, int) {
	var out bytes.Buffer
	stripped := 0

	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			stripped++
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		val := strings.TrimSpace(trimmed[eq+1:])
		if !isSafeNpmrcDirective(key, val) {
			stripped++
			continue
		}
		out.WriteString(key)
		out.WriteByte('=')
		out.WriteString(val)
		out.WriteByte('\n')
	}
	return out.Bytes(), stripped
}

func isSafeNpmrcDirective(key, val string) bool {
	if key == "" || val == "" {
		return false
	}
	// Never allow environment variable interpolation (${NPM_TOKEN}) or URLs with embedded credentials.
	if strings.Contains(val, "${") || strings.Contains(key, "${") {
		return false
	}
	lowKey := strings.ToLower(key)
	for _, forbidden := range []string{"auth", "token", "password", "secret", "cert", "keyfile", "cafile", "username", "email", "bearer"} {
		if strings.Contains(lowKey, forbidden) {
			return false
		}
	}
	// Reject registry-scoped auth paths like //registry.npmjs.org/:...
	if strings.HasPrefix(lowKey, "//") {
		return false
	}

	// Allow scoped registry mappings (@scope:registry=https://...) when URL has no userinfo.
	if strings.HasPrefix(lowKey, "@") && strings.HasSuffix(lowKey, ":registry") {
		return isSafeRegistryURL(val)
	}
	if !safeNpmrcKeys[lowKey] {
		return false
	}
	if lowKey == "registry" {
		return isSafeRegistryURL(val)
	}
	return true
}

func isSafeRegistryURL(raw string) bool {
	u, err := url.Parse(strings.Trim(raw, `"'`))
	if err != nil {
		return false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	if u.Host == "" || u.User != nil {
		return false
	}
	return true
}
