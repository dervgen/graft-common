// Package configspec provides shared zero-dependency remote agent configuration
// risk-tier classification, RFC 7396 merge patch application, and zero-secret validation
// shared across graft-console and graft-agent.
package configspec

import (
	"encoding/json"
	"errors"
	"fmt"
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

	validEnvKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

	secretKeyNames = map[string]bool{
		"token":             true,
		"pat":               true,
		"secret":            true,
		"client_secret":     true,
		"password":          true,
		"passwd":            true,
		"private_key":       true,
		"ssh_key":           true,
		"passphrase":        true,
		"api_key":           true,
		"access_key":        true,
		"bearer":            true,
		"authorization":     true,
		"credentials":       true,
		"credential":        true,
		"adc_json":          true,
		"connection_string": true,
		"dsn":               true,
		"sealing_privkey":   true,
		"git_vault_key":     true,
		"encryption_key":    true,
		"master_key":        true,
		"raw_key":           true,
		"jwt":               true,
	}

	secretValuePrefixes = []string{
		"ghp_",
		"gho_",
		"ghu_",
		"ghs_",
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
		"xoxb-",
		"xoxp-",
		"-----BEGIN ",
	}

	protectedEnvPrefixes = []string{
		"GRAFT_", "LD_", "DYLD_", "AWS_", "GOOGLE_", "GCP_",
		"GITHUB_", "GITLAB_", "OPENAI_", "ANTHROPIC_", "GEMINI_", "AZURE_", "SSH_",
	}

	protectedEnvExact = map[string]bool{
		"PATH": true, "PATHEXT": true, "HOME": true, "USERPROFILE": true,
		"TMP": true, "TEMP": true, "TMPDIR": true, "SYSTEMROOT": true,
		"WINDIR": true, "COMSPEC": true, "LOCALAPPDATA": true, "APPDATA": true,
		"XDG_CACHE_HOME": true, "XDG_RUNTIME_DIR": true, "DISPLAY": true,
		"WAYLAND_DISPLAY": true, "NODE_OPTIONS": true, "PYTHONSTARTUP": true,
		"PYTHONHOME": true, "IFS": true, "SHELL": true,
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

// ContainsSecretMaterial reports whether s matches known credential token prefixes or PEM headers.
func ContainsSecretMaterial(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	for _, p := range secretValuePrefixes {
		if strings.HasPrefix(trimmed, p) || strings.Contains(trimmed, "-----BEGIN ") {
			return true
		}
	}
	// Detect URLs embedding userinfo passwords (https://user:pass@host).
	if (strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://")) && strings.Contains(trimmed, "@") {
		rest := strings.TrimPrefix(strings.TrimPrefix(trimmed, "https://"), "http://")
		authority, _, _ := strings.Cut(rest, "/")
		if strings.Contains(authority, "@") && strings.Contains(strings.SplitN(authority, "@", 2)[0], ":") {
			return true
		}
	}
	return false
}

// ValidateNoSecrets recursively inspects patch for forbidden secret field names,
// raw token prefixes, and protected plugin env overrides.
func ValidateNoSecrets(patch map[string]any) error {
	return scanSecretsValue("", patch, 0)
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
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := val[k]
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl == "secret_env" || kl == "secret_header_env" {
				m, ok := child.(map[string]any)
				if !ok && child != nil {
					return fmt.Errorf("%w: %q must be an object mapping target key to host env var name", ErrSecretPolicyBlocked, childPath)
				}
				for targetKey, hostEnvRaw := range m {
					if kl == "secret_env" && IsProtectedEnvKey(targetKey) {
						return fmt.Errorf("%w: %s.%s overrides protected env key", ErrSecretPolicyBlocked, childPath, targetKey)
					}
					if hostEnvRaw == nil {
						continue
					}
					hostEnv, ok := hostEnvRaw.(string)
					if !ok || !validEnvKeyRe.MatchString(strings.TrimSpace(hostEnv)) {
						return fmt.Errorf("%w: %s.%s must reference a valid host env var name", ErrSecretPolicyBlocked, childPath, targetKey)
					}
				}
				continue
			}
			if secretKeyNames[kl] {
				return fmt.Errorf("%w: forbidden secret field %q", ErrSecretPolicyBlocked, childPath)
			}
			if kl == "env" || kl == "headers" {
				if m, ok := child.(map[string]any); ok {
					for ek, ev := range m {
						if kl == "env" && IsProtectedEnvKey(ek) {
							return fmt.Errorf("%w: %s.%s overrides protected env key", ErrSecretPolicyBlocked, childPath, ek)
						}
						if s, ok := ev.(string); ok && ContainsSecretMaterial(s) {
							return fmt.Errorf("%w: %s.%s resembles credential material", ErrSecretPolicyBlocked, childPath, ek)
						}
					}
					continue
				}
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

// ApplyMergePatch applies an RFC 7396 JSON Merge Patch to a deep copy of base.
func ApplyMergePatch(base, patch map[string]any) (map[string]any, error) {
	clonedBase, err := deepCopyMap(base)
	if err != nil {
		return nil, err
	}
	res, err := mergeRecursive(clonedBase, patch, 0)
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

func deepCopyMap(in map[string]any) (map[string]any, error) {
	if in == nil {
		return map[string]any{}, nil
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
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
	if err := ValidateNoSecrets(patch); err != nil {
		res.Valid = false
		res.SecretBlocked = true
		res.MaxTier = TierImmutable
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	merged, err := ApplyMergePatch(base, patch)
	if err != nil {
		res.Valid = false
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.Merged = merged

	keys := make([]string, 0, len(patch))
	for k := range patch {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		classifyTopKey(k, base[k], merged[k], patch[k], &res)
	}
	sort.Strings(res.RestartRequiredFields)
	if res.MaxTier == TierExpand {
		res.ApprovalRequired = true
	}
	if res.MaxTier == TierImmutable {
		res.Valid = false
	}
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

func classifyTopKey(key string, before, after, rawPatch any, res *PlanResult) {
	switch key {
	case "agent_id", "token_file", "console_url", "data_dir", "trusted_policy_pubkeys":
		if !reflect.DeepEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "immutable", Tier: TierImmutable,
				Reason: "host identity and trust roots can only be modified locally",
			})
		}
	case "allow_unsandboxed_exec":
		bBool, _ := before.(bool)
		aBool, _ := after.(bool)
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
	case "agent_name", "labels", "tags":
		if !reflect.DeepEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "tighten", Tier: TierTighten,
				Reason: "metadata update",
			})
		}
	case "max_mode":
		classifyMode("max_mode", before, after, res)
	case "max_exec_concurrency":
		classifyNumber("max_exec_concurrency", before, after, false, "enforced", res)
	case "resources":
		classifyResources(asMap(before), asMap(after), asMap(rawPatch), res)
	case "logging":
		classifyLogging(asMap(before), asMap(after), asMap(rawPatch), res)
	case "capabilities":
		classifyCapabilities(asMap(before), asMap(after), asMap(rawPatch), res)
	case "allowed_roots":
		classifyStringSubset("allowed_roots", before, after, false, "host_path_jail", res)
	case "allowed_commands", "command_profiles":
		classifyStringSubset(key, before, after, false, "enforced", res)
	case "custom_commands":
		classifyCustomCommands(before, after, res)
	case "projects":
		classifyProjects(before, after, res)
	case "permissions":
		classifyPermissions(before, after, res)
	case "plugins":
		classifyPlugins(asMap(before), asMap(after), asMap(rawPatch), res)
	case "global_rules_path":
		if !reflect.DeepEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "expand", Tier: TierExpand,
				Reason: "changing global rules source alters agent prompt boundaries",
			})
		}
	default:
		if !reflect.DeepEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "expand", Tier: TierExpand,
				Reason: "unknown field requires explicit human approval (fail-closed)",
			})
		}
	}
}

func modeRank(v any) (int, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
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
	if reflect.DeepEqual(before, after) {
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
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func classifyNumber(path string, before, after any, restart bool, enforcement string, res *PlanResult) {
	if reflect.DeepEqual(before, after) {
		return
	}
	bv, bOK := toFloat(before)
	av, aOK := toFloat(after)
	if bOK && aOK && av < bv {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, RestartRequired: restart, Enforcement: enforcement, Reason: "lowers resource quota"})
		return
	}
	addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, RestartRequired: restart, Enforcement: enforcement, Reason: "raises resource quota"})
}

func classifyResources(before, after, rawPatch map[string]any, res *PlanResult) {
	keys := sortedKeys(rawPatch)
	for _, k := range keys {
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
			if !reflect.DeepEqual(before[k], after[k]) {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, Reason: "unknown resource field"})
			}
		}
	}
}

func payloadModeRank(v any) int {
	s, _ := v.(string)
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "metadata":
		return 1
	case "preview":
		return 2
	case "full":
		return 3
	default:
		return 4
	}
}

func classifyLogging(before, after, rawPatch map[string]any, res *PlanResult) {
	for _, k := range sortedKeys(rawPatch) {
		p := "logging." + k
		if reflect.DeepEqual(before[k], after[k]) {
			continue
		}
		switch k {
		case "payload_mode":
			if payloadModeRank(after[k]) <= payloadModeRank(before[k]) {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "tighten", Tier: TierTighten, Reason: "reduces logged payload detail"})
			} else {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, Reason: "increases logged payload exposure"})
			}
		case "level", "retention_days", "max_file_mb":
			addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "tighten", Tier: TierTighten, Reason: "local logging preference"})
		default:
			addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, Reason: "unknown logging field"})
		}
	}
}

func classifyCapabilities(before, after, rawPatch map[string]any, res *PlanResult) {
	for _, k := range sortedKeys(rawPatch) {
		p := "capabilities." + k
		bBool, _ := before[k].(bool)
		aBool, _ := after[k].(bool)
		if bBool == aBool {
			continue
		}
		if !aBool && bBool {
			addDiff(res, FieldDiff{Path: p, Before: bBool, After: aBool, Classification: "tighten", Tier: TierTighten, Reason: "disables capability"})
		} else {
			addDiff(res, FieldDiff{Path: p, Before: bBool, After: aBool, Classification: "expand", Tier: TierExpand, Reason: "enables capability"})
		}
	}
}

func classifyStringSubset(path string, before, after any, restart bool, enforcement string, res *PlanResult) {
	if reflect.DeepEqual(before, after) {
		return
	}
	bSet := toStringSet(before)
	aSet := toStringSet(after)
	added := false
	for s := range aSet {
		if !bSet[s] {
			added = true
			break
		}
	}
	if !added {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, RestartRequired: restart, Enforcement: enforcement, Reason: "only removes existing entries"})
		return
	}
	addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, RestartRequired: restart, Enforcement: enforcement, Reason: "adds new entries"})
}

func classifyCustomCommands(before, after any, res *PlanResult) {
	if reflect.DeepEqual(before, after) {
		return
	}
	bNames := extractObjectKeySet(before, "name")
	aNames := extractObjectKeySet(after, "name")
	if isSubsetOfMapKeys(aNames, bNames) && len(aNames) < len(bNames) {
		addDiff(res, FieldDiff{Path: "custom_commands", Before: before, After: after, Classification: "tighten", Tier: TierTighten, Reason: "removes custom commands"})
		return
	}
	addDiff(res, FieldDiff{Path: "custom_commands", Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "adds or modifies custom commands"})
}

func classifyProjects(before, after any, res *PlanResult) {
	if reflect.DeepEqual(before, after) {
		return
	}
	bNames := extractObjectKeySet(before, "alias")
	aNames := extractObjectKeySet(after, "alias")
	if isSubsetOfMapKeys(aNames, bNames) && len(aNames) < len(bNames) {
		addDiff(res, FieldDiff{Path: "projects", Before: before, After: after, Classification: "tighten", Tier: TierTighten, Reason: "removes registered project aliases"})
		return
	}
	addDiff(res, FieldDiff{Path: "projects", Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "adds or modifies project mounts"})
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
		if !ok {
			return nil, false
		}
		a, _ := m["action"].(string)
		r, _ := m["resource"].(string)
		e, _ := m["effect"].(string)
		out = append(out, permEntry{
			Action:   strings.ToLower(strings.TrimSpace(a)),
			Resource: strings.TrimSpace(r),
			Effect:   strings.ToLower(strings.TrimSpace(e)),
		})
	}
	return out, true
}

func classifyPermissions(before, after any, res *PlanResult) {
	if reflect.DeepEqual(before, after) {
		return
	}
	bRules, bOK := parsePermEntries(before)
	aRules, aOK := parsePermEntries(after)
	if !bOK || !aOK {
		addDiff(res, FieldDiff{Path: "permissions", Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "invalid or non-array permission rules"})
		return
	}
	// Monotonic tightening: existing prefix is preserved intact and every appended rule is deny/ask.
	if len(aRules) >= len(bRules) && reflect.DeepEqual(aRules[:len(bRules)], bRules) {
		strictOnly := true
		for _, r := range aRules[len(bRules):] {
			if r.Effect != "deny" && r.Effect != "ask" {
				strictOnly = false
				break
			}
		}
		if strictOnly {
			addDiff(res, FieldDiff{Path: "permissions", Before: before, After: after, Classification: "tighten", Tier: TierTighten, Reason: "only appends deny/ask rules"})
			return
		}
	}
	addDiff(res, FieldDiff{Path: "permissions", Before: before, After: after, Classification: "expand", Tier: TierExpand, Reason: "adds allow rules or reorders/removes existing rules"})
}

func tierRank(v any) int {
	s, _ := v.(string)
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "A":
		return 1
	case "B":
		return 2
	case "C":
		return 3
	default:
		return 2
	}
}

func classifyPlugins(before, after, rawPatch map[string]any, res *PlanResult) {
	for _, id := range sortedKeys(rawPatch) {
		p := "plugins." + id
		bCfg := asMap(before[id])
		aVal := after[id]
		if aVal == nil {
			if len(bCfg) > 0 {
				addDiff(res, FieldDiff{Path: p, Before: bCfg, After: nil, Classification: "tighten", Tier: TierTighten, RestartRequired: true, Reason: "removes plugin"})
			}
			continue
		}
		aCfg := asMap(aVal)
		if reflect.DeepEqual(bCfg, aCfg) {
			continue
		}
		bEnabled, _ := bCfg["enabled"].(bool)
		aEnabled, _ := aCfg["enabled"].(bool)
		if !bEnabled && aEnabled {
			addDiff(res, FieldDiff{Path: p, Before: bCfg, After: aCfg, Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "enables plugin"})
			continue
		}
		if bEnabled && !aEnabled {
			if onlyTightenOrDisable(bCfg, aCfg) {
				addDiff(res, FieldDiff{Path: p, Before: bCfg, After: aCfg, Classification: "tighten", Tier: TierTighten, RestartRequired: true, Reason: "disables plugin"})
				continue
			}
		}
		if onlyTightenOrDisable(bCfg, aCfg) {
			addDiff(res, FieldDiff{Path: p, Before: bCfg, After: aCfg, Classification: "tighten", Tier: TierTighten, RestartRequired: true, Reason: "tightens plugin risk ceiling or tool filters"})
			continue
		}
		addDiff(res, FieldDiff{Path: p, Before: bCfg, After: aCfg, Classification: "expand", Tier: TierExpand, RestartRequired: true, Reason: "modifies plugin command/url/env/tier"})
	}
}

func onlyTightenOrDisable(before, after map[string]any) bool {
	seen := make(map[string]bool)
	for k := range before {
		seen[k] = true
	}
	for k := range after {
		seen[k] = true
	}
	for k := range seen {
		if reflect.DeepEqual(before[k], after[k]) {
			continue
		}
		switch k {
		case "enabled":
			a, _ := after[k].(bool)
			if a {
				return false
			}
		case "max_tier":
			if tierRank(after[k]) > tierRank(before[k]) {
				return false
			}
		case "max_tools", "timeout_seconds":
			bv, bOK := toFloat(before[k])
			av, aOK := toFloat(after[k])
			if !bOK || !aOK || av > bv {
				return false
			}
		case "include_tools":
			bSet, aSet := toStringSet(before[k]), toStringSet(after[k])
			if len(bSet) == 0 || !isSubsetOfMapKeys(aSet, bSet) {
				return false
			}
		case "exclude_tools":
			bSet, aSet := toStringSet(before[k]), toStringSet(after[k])
			if !isSubsetOfMapKeys(bSet, aSet) {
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

func toStringSet(v any) map[string]bool {
	out := make(map[string]bool)
	switch arr := v.(type) {
	case []string:
		for _, s := range arr {
			out[strings.TrimSpace(s)] = true
		}
	case []any:
		for _, item := range arr {
			if s, ok := item.(string); ok {
				out[strings.TrimSpace(s)] = true
			}
		}
	}
	return out
}

func extractObjectKeySet(v any, key string) map[string]bool {
	out := make(map[string]bool)
	arr, ok := v.([]any)
	if !ok {
		return out
	}
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
				out[strings.TrimSpace(s)] = true
			}
		}
	}
	return out
}

func isSubsetOfMapKeys(sub, super map[string]bool) bool {
	for k := range sub {
		if !super[k] {
			return false
		}
	}
	return true
}
