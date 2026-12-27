package mcpscope

import "slices"

// AgentScopePolicy declares optional per-agent MCP scope restrictions.
// When nil or both AllowedScopes and DeniedScopes are empty, ALL scopes are allowed by default.
// DeniedScopes always override AllowedScopes (deny-overrides).
type AgentScopePolicy struct {
	AllowedScopes []string `json:"allowed_scopes,omitempty"`
	DeniedScopes  []string `json:"denied_scopes,omitempty"`
}

// Clone returns a deep copy of p (nil-preserving).
func (p *AgentScopePolicy) Clone() *AgentScopePolicy {
	if p == nil {
		return nil
	}
	return &AgentScopePolicy{
		AllowedScopes: slices.Clone(p.AllowedScopes),
		DeniedScopes:  slices.Clone(p.DeniedScopes),
	}
}

// IsUnrestricted reports whether p imposes no scope restrictions (default all allowed).
func (p *AgentScopePolicy) IsUnrestricted() bool {
	return p == nil || (len(p.AllowedScopes) == 0 && len(p.DeniedScopes) == 0)
}

// NormalizeAgentScopePolicy validates, deduplicates, and sorts an AgentScopePolicy.
// Returns nil when both lists are empty (representing unrestricted default-all).
func NormalizeAgentScopePolicy(in *AgentScopePolicy) (*AgentScopePolicy, error) {
	if in == nil {
		return nil, nil
	}
	allowed, err := NormalizeAtomicList(in.AllowedScopes)
	if err != nil {
		return nil, err
	}
	denied, err := NormalizeAtomicList(in.DeniedScopes)
	if err != nil {
		return nil, err
	}
	if len(allowed) == 0 && len(denied) == 0 {
		return nil, nil
	}
	out := &AgentScopePolicy{}
	if len(allowed) > 0 {
		out.AllowedScopes = allowed
	}
	if len(denied) > 0 {
		out.DeniedScopes = denied
	}
	return out, nil
}

// EvaluateAgentScopes resolves an AgentScopePolicy to its effective ScopeSet.
// Unrestricted (nil/empty) resolves to all 19 canonical atomic scopes.
func EvaluateAgentScopes(pol *AgentScopePolicy) ScopeSet {
	if pol.IsUnrestricted() {
		return ExpandImplications(AllAtomicScopes())
	}
	var base ScopeSet
	if len(pol.AllowedScopes) > 0 {
		base = ExpandImplications(pol.AllowedScopes)
	} else {
		base = ExpandImplications(AllAtomicScopes())
	}
	for k := range ExpandDenies(pol.DeniedScopes) {
		delete(base, k)
	}
	return base
}

// EvaluateEffectiveAgentScopes intersects control-plane (cloud) and agent-local MCP scope policies.
// Neither side can widen the other; both default to all scopes allowed when nil/empty.
func EvaluateEffectiveAgentScopes(cloudPol, localPol *AgentScopePolicy) ScopeSet {
	return EvaluateAgentScopes(cloudPol).Intersect(EvaluateAgentScopes(localPol))
}

// AgentAllowsToolCall checks whether an agent with policy pol permits invoking toolName with args.
// Returns (true, "") when allowed, or (false, missingScope) when denied.
func AgentAllowsToolCall(pol *AgentScopePolicy, toolName string, args map[string]any) (bool, string) {
	if pol.IsUnrestricted() {
		return true, ""
	}
	reqScopes, ok := RequiredScopesForToolCall(toolName, args, false)
	if !ok || len(reqScopes) == 0 {
		return false, ""
	}
	allowed := EvaluateAgentScopes(pol)
	for _, sc := range reqScopes {
		if !allowed.Has(sc) {
			return false, sc
		}
	}
	return true, ""
}
