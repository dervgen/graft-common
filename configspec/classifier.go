// Package configspec provides shared zero-dependency remote agent configuration
// risk-tier classification, RFC 7396 merge patch application, and zero-secret validation
// shared across graft-console and graft-agent.
package configspec

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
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

var (
	knownTopKeys = []string{
		"agent_id", "token_file", "console_url", "data_dir", "trusted_policy_pubkeys",
		"auto_update", "auto_start", "extensions", "trusted_actions", "cloud_templates",
		"allow_unsandboxed_exec", "agent_name", "labels", "tags", "max_mode",
		"max_exec_concurrency", "max_call_concurrency", "remote_config_max_auto_tier", "allow_remote_view",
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
		"extensions":             true,
		"trusted_actions":        true,
		"cloud_templates":        true,
		"allow_unsandboxed_exec": true,
	}
)

// FieldDiff captures one changed configuration field, its risk classification, and reload behavior.
type FieldDiff struct {
	Before          any      `json:"before,omitempty"`
	After           any      `json:"after,omitempty"`
	Path            string   `json:"path"`
	Classification  string   `json:"classification"`
	Enforcement     string   `json:"enforcement,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	Tier            RiskTier `json:"tier"`
	RestartRequired bool     `json:"restart_required,omitempty"`
}

// PlanResult summarizes dry-run validation, risk tiering, and merged configuration state.
type PlanResult struct {
	Merged                map[string]any  `json:"merged,omitempty"`
	Errors                []string        `json:"errors,omitempty"`
	Diff                  []FieldDiff     `json:"diff,omitempty"`
	RestartRequiredFields []string        `json:"restart_required_fields,omitempty"`
	Warnings              []PolicyWarning `json:"warnings,omitempty"`
	SecretFindings        []SecretFinding `json:"secret_findings,omitempty"`
	MaxTier               RiskTier        `json:"risk_tier"`
	Valid                 bool            `json:"valid"`
	SecretBlocked         bool            `json:"secret_blocked,omitempty"`
	ApprovalRequired      bool            `json:"approval_required"`
}

// ClassifyConfigPatch validates a patch against zero-secret rules, merges it onto base,
// and assigns Tier 0..3 classifications for every changed field.
func ClassifyConfigPatch(base, patch map[string]any) PlanResult {
	return ClassifyConfigPatchWithOptions(base, patch, ClassifyOptions{
		SecretMode: SecretModeBlock,
	})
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
	case "extensions", "trusted_actions", "cloud_templates":
		if !valuesEqual(before, after) {
			addDiff(res, FieldDiff{
				Path: key, Before: before, After: after,
				Classification: "immutable", Tier: TierImmutable,
				Reason: "local extensions, trusted action pins, and cloud templates can only be modified locally",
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
		classifyNumber("max_exec_concurrency", before, after, false, "enforced", res)
	case "max_call_concurrency":
		classifyNumber("max_call_concurrency", before, after, false, "enforced", res)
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
