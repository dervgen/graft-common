package configspec

import (
	"reflect"
	"strings"
)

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
		case "max_workspaces", "max_workdirs", "workspace_ttl_hours", "workspace_idle_ttl_hours", "auto_gc_interval_minutes":
			classifyNumber(p, before[k], after[k], false, "enforced", res)
		case "auto_cleanup_merged_pr":
			if valuesEqual(before[k], after[k]) {
				continue
			}
			bBool, bOK := before[k].(bool)
			aBool, aOK := after[k].(bool)
			if !aOK || (before[k] != nil && !bOK) {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: after[k], Classification: "expand", Tier: TierExpand, Enforcement: "enforced", Reason: "non-boolean or cleared auto_cleanup_merged_pr"})
				continue
			}
			if aBool {
				addDiff(res, FieldDiff{Path: p, Before: before[k], After: aBool, Classification: "tighten", Tier: TierTighten, Enforcement: "enforced", Reason: "enables automatic cleanup of merged PR workspaces"})
			} else {
				addDiff(res, FieldDiff{Path: p, Before: bBool, After: aBool, Classification: "expand", Tier: TierExpand, Enforcement: "enforced", Reason: "disables automatic cleanup of merged PR workspaces"})
			}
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
		if k == "allowed_mcp_scopes" {
			classifyAllowedMCPScopes(p, before[k], after[k], res)
			continue
		}
		if k == "denied_mcp_scopes" {
			classifyDeniedMCPScopes(p, before[k], after[k], res)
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

func classifyAllowedMCPScopes(path string, before, after any, res *PlanResult) {
	// Empty/nil allowed_mcp_scopes means ALL scopes are allowed.
	bSet, bOK := parseStrictStringSet(before)
	aSet, aOK := parseStrictStringSet(after)
	if !aOK || len(aSet) == 0 {
		// Clearing or setting empty expands back to unrestricted (all scopes).
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, Enforcement: "enforced", Reason: "widens or clears agent allowed_mcp_scopes"})
		return
	}
	if !bOK || len(bSet) == 0 {
		// Moving from unrestricted (all) to a non-empty allowlist strictly tightens permissions.
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, Enforcement: "enforced", Reason: "restricts agent to explicit MCP scope allowlist"})
		return
	}
	if isSubsetOfMapKeys(aSet, bSet) {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, Enforcement: "enforced", Reason: "narrows agent allowed_mcp_scopes"})
		return
	}
	addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, Enforcement: "enforced", Reason: "adds new scopes to agent allowed_mcp_scopes"})
}

func classifyDeniedMCPScopes(path string, before, after any, res *PlanResult) {
	bSet, bOK := parseStrictStringSet(before)
	aSet, aOK := parseStrictStringSet(after)
	if !aOK {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, Enforcement: "enforced", Reason: "clears or invalidates agent denied_mcp_scopes"})
		return
	}
	if !bOK || len(bSet) == 0 {
		if len(aSet) > 0 {
			addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, Enforcement: "enforced", Reason: "adds agent denied_mcp_scopes restrictions"})
			return
		}
		return
	}
	if isSubsetOfMapKeys(bSet, aSet) {
		addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "tighten", Tier: TierTighten, Enforcement: "enforced", Reason: "only appends to agent denied_mcp_scopes"})
		return
	}
	addDiff(res, FieldDiff{Path: path, Before: before, After: after, Classification: "expand", Tier: TierExpand, Enforcement: "enforced", Reason: "removes entries from agent denied_mcp_scopes"})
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
