package configspec

import (
	"fmt"
	"slices"
	"strings"
)

// canonicalMCPScopeImplies mirrors the 19-scope atomic vocabulary and direct implication
// edges from package mcpscope without introducing a configspec -> mcpscope -> protocol cycle.
// Parity with mcpscope.Catalog() is enforced by TestConfigSpecMCPScopeLatticeParity.
var canonicalMCPScopeImplies = map[string][]string{
	"mcp:routing:read":    nil,
	"mcp:routing:mode":    {"mcp:routing:read"},
	"mcp:workspace:read":  nil,
	"mcp:workspace:write": {"mcp:workspace:read"},
	"mcp:dev:read":        nil,
	"mcp:dev:exec":        {"mcp:dev:read"},
	"mcp:dev:actions":     {"mcp:dev:read"},
	"mcp:dev:release":     {"mcp:vcs:read"},
	"mcp:vcs:read":        nil,
	"mcp:vcs:write":       {"mcp:vcs:read"},
	"mcp:fleet:read":      nil,
	"mcp:fleet:write":     {"mcp:fleet:read"},
	"mcp:plugins:use":     nil,
	"mcp:plugins:manage":  {"mcp:plugins:use"},
	"mcp:remote:ssh":      nil,
	"mcp:remote:colab":    nil,
	"mcp:config:read":     nil,
	"mcp:config:write":    {"mcp:config:read"},
	"mcp:legacy:exec":     nil,
}

// CanonicalMCPScopeImplies returns a copy of the 19-scope implication table used during
// remote config patch classification.
func CanonicalMCPScopeImplies() map[string][]string {
	out := make(map[string][]string, len(canonicalMCPScopeImplies))
	for id, children := range canonicalMCPScopeImplies {
		out[id] = slices.Clone(children)
	}
	return out
}

func parseMCPScopeArray(v any) (scopes []string, valid bool, errReason string) {
	if v == nil {
		return nil, true, ""
	}
	var rawItems []string
	switch arr := v.(type) {
	case []string:
		rawItems = arr
	case []any:
		rawItems = make([]string, 0, len(arr))
		for i, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil, false, fmt.Sprintf("entry [%d] must be a string", i)
			}
			rawItems = append(rawItems, s)
		}
	default:
		return nil, false, "value must be an array of canonical MCP scope strings"
	}

	seen := make(map[string]bool, len(rawItems))
	out := make([]string, 0, len(rawItems))
	for i, raw := range rawItems {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id == "" {
			return nil, false, fmt.Sprintf("entry [%d] must not be empty", i)
		}
		if _, ok := canonicalMCPScopeImplies[id]; !ok {
			return nil, false, fmt.Sprintf("unknown MCP scope %q", raw)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, true, ""
}

func expandMCPScopeImplications(scopes []string) map[string]bool {
	out := make(map[string]bool, len(scopes))
	queue := make([]string, 0, len(scopes))
	for _, id := range scopes {
		if _, ok := canonicalMCPScopeImplies[id]; ok && !out[id] {
			out[id] = true
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range canonicalMCPScopeImplies[cur] {
			if !out[child] {
				out[child] = true
				queue = append(queue, child)
			}
		}
	}
	return out
}

func expandMCPScopeDenies(scopes []string) map[string]bool {
	out := make(map[string]bool, len(scopes))
	queue := make([]string, 0, len(scopes))
	for _, id := range scopes {
		if _, ok := canonicalMCPScopeImplies[id]; ok && !out[id] {
			out[id] = true
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for parent, children := range canonicalMCPScopeImplies {
			if !out[parent] && slices.Contains(children, cur) {
				out[parent] = true
				queue = append(queue, parent)
			}
		}
	}
	return out
}

const (
	mcpClassExpand  = "expand"
	mcpClassTighten = "tighten"
	mcpEnfEnforced  = "enforced"
)

func classifyAllowedMCPScopes(path string, before, after any, res *PlanResult) {
	bScopes, bOK, _ := parseMCPScopeArray(before)
	aScopes, aOK, aErr := parseMCPScopeArray(after)
	if !aOK {
		res.Valid = false
		res.Errors = append(res.Errors, fmt.Sprintf("invalid %s: %s", path, aErr))
		addDiff(res, FieldDiff{
			Path: path, Before: before, After: after,
			Classification: mcpClassExpand, Tier: TierExpand, Enforcement: mcpEnfEnforced,
			Reason: "invalid agent allowed_mcp_scopes entry (" + aErr + ")",
		})
		return
	}
	// Empty/nil allowed_mcp_scopes means ALL scopes are allowed.
	if len(aScopes) == 0 {
		if bOK && len(bScopes) == 0 {
			return
		}
		addDiff(res, FieldDiff{
			Path: path, Before: before, After: after,
			Classification: mcpClassExpand, Tier: TierExpand, Enforcement: mcpEnfEnforced,
			Reason: "widens or clears agent allowed_mcp_scopes back to unrestricted",
		})
		return
	}
	if !bOK {
		addDiff(res, FieldDiff{
			Path: path, Before: before, After: after,
			Classification: mcpClassExpand, Tier: TierExpand, Enforcement: mcpEnfEnforced,
			Reason: "replaces malformed agent allowed_mcp_scopes",
		})
		return
	}
	if len(bScopes) == 0 {
		// Moving from unrestricted (all) to a valid non-empty allowlist strictly tightens permissions.
		addDiff(res, FieldDiff{
			Path: path, Before: before, After: after,
			Classification: mcpClassTighten, Tier: TierTighten, Enforcement: mcpEnfEnforced,
			Reason: "restricts agent to explicit MCP scope allowlist",
		})
		return
	}
	bExpanded := expandMCPScopeImplications(bScopes)
	aExpanded := expandMCPScopeImplications(aScopes)
	if isSubsetOfMapKeys(aExpanded, bExpanded) {
		if isSubsetOfMapKeys(bExpanded, aExpanded) {
			// Semantically identical effective allowlist (e.g. redundant implied child or case/order normalization).
			addDiff(res, FieldDiff{
				Path: path, Before: before, After: after,
				Classification: mcpClassTighten, Tier: TierTighten, Enforcement: mcpEnfEnforced,
				Reason: "normalizes agent allowed_mcp_scopes without widening effective scopes",
			})
			return
		}
		addDiff(res, FieldDiff{
			Path: path, Before: before, After: after,
			Classification: mcpClassTighten, Tier: TierTighten, Enforcement: mcpEnfEnforced,
			Reason: "narrows agent allowed_mcp_scopes",
		})
		return
	}
	addDiff(res, FieldDiff{
		Path: path, Before: before, After: after,
		Classification: mcpClassExpand, Tier: TierExpand, Enforcement: mcpEnfEnforced,
		Reason: "adds new scopes to agent allowed_mcp_scopes",
	})
}

func classifyDeniedMCPScopes(path string, before, after any, res *PlanResult) {
	bScopes, bOK, _ := parseMCPScopeArray(before)
	aScopes, aOK, aErr := parseMCPScopeArray(after)
	if !aOK {
		res.Valid = false
		res.Errors = append(res.Errors, fmt.Sprintf("invalid %s: %s", path, aErr))
		addDiff(res, FieldDiff{
			Path: path, Before: before, After: after,
			Classification: mcpClassExpand, Tier: TierExpand, Enforcement: mcpEnfEnforced,
			Reason: "invalid agent denied_mcp_scopes entry (" + aErr + ")",
		})
		return
	}
	if !bOK {
		addDiff(res, FieldDiff{
			Path: path, Before: before, After: after,
			Classification: mcpClassExpand, Tier: TierExpand, Enforcement: mcpEnfEnforced,
			Reason: "replaces malformed agent denied_mcp_scopes",
		})
		return
	}
	bDenied := expandMCPScopeDenies(bScopes)
	aDenied := expandMCPScopeDenies(aScopes)
	if len(bDenied) == 0 {
		if len(aDenied) > 0 {
			addDiff(res, FieldDiff{
				Path: path, Before: before, After: after,
				Classification: mcpClassTighten, Tier: TierTighten, Enforcement: mcpEnfEnforced,
				Reason: "adds agent denied_mcp_scopes restrictions",
			})
		}
		return
	}
	if isSubsetOfMapKeys(bDenied, aDenied) {
		addDiff(res, FieldDiff{
			Path: path, Before: before, After: after,
			Classification: mcpClassTighten, Tier: TierTighten, Enforcement: mcpEnfEnforced,
			Reason: "maintains or expands agent denied_mcp_scopes restrictions",
		})
		return
	}
	addDiff(res, FieldDiff{
		Path: path, Before: before, After: after,
		Classification: mcpClassExpand, Tier: TierExpand, Enforcement: mcpEnfEnforced,
		Reason: "removes entries from agent denied_mcp_scopes",
	})
}
