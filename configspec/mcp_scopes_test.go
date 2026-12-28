package configspec

import "testing"

func TestClassifyCapabilitiesMCPScopes(t *testing.T) {
	// 1. Restricting from unrestricted (nil) -> non-empty allowlist = TierTighten.
	res := ClassifyConfigPatch(
		map[string]any{"capabilities": map[string]any{}},
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []any{"mcp:workspace:read", "mcp:vcs:read"}}},
	)
	if res.MaxTier != TierTighten {
		t.Fatalf("restricting to allowlist MaxTier = %d, want TierTighten (%d)", res.MaxTier, TierTighten)
	}

	// 2. Narrowing existing allowlist = TierTighten.
	res = ClassifyConfigPatch(
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []any{"mcp:workspace:read", "mcp:vcs:read"}}},
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []any{"mcp:workspace:read"}}},
	)
	if res.MaxTier != TierTighten {
		t.Fatalf("narrowing allowlist MaxTier = %d, want TierTighten", res.MaxTier)
	}

	// 3. Widening allowlist or clearing back to empty (all) = TierExpand.
	res = ClassifyConfigPatch(
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []any{"mcp:workspace:read"}}},
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []any{"mcp:workspace:read", "mcp:dev:exec"}}},
	)
	if res.MaxTier != TierExpand {
		t.Fatalf("widening allowlist MaxTier = %d, want TierExpand", res.MaxTier)
	}
	res = ClassifyConfigPatch(
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []any{"mcp:workspace:read"}}},
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []any{}}},
	)
	if res.MaxTier != TierExpand {
		t.Fatalf("clearing allowlist MaxTier = %d, want TierExpand", res.MaxTier)
	}

	// 4. Appending to denied_mcp_scopes = TierTighten; removing = TierExpand.
	res = ClassifyConfigPatch(
		map[string]any{"capabilities": map[string]any{"denied_mcp_scopes": []any{"mcp:dev:release"}}},
		map[string]any{"capabilities": map[string]any{"denied_mcp_scopes": []any{"mcp:dev:release", "mcp:remote:ssh"}}},
	)
	if res.MaxTier != TierTighten {
		t.Fatalf("appending denied_mcp_scopes MaxTier = %d, want TierTighten", res.MaxTier)
	}
	res = ClassifyConfigPatch(
		map[string]any{"capabilities": map[string]any{"denied_mcp_scopes": []any{"mcp:dev:release", "mcp:remote:ssh"}}},
		map[string]any{"capabilities": map[string]any{"denied_mcp_scopes": []any{"mcp:dev:release"}}},
	)
	if res.MaxTier != TierExpand {
		t.Fatalf("removing denied_mcp_scopes MaxTier = %d, want TierExpand", res.MaxTier)
	}

	// 5. Semantic implication narrowing (workspace:write -> workspace:read) = TierTighten,
	// and upward deny tightening (vcs:write -> vcs:read, which implies denying vcs:write & dev:release) = TierTighten.
	res = ClassifyConfigPatch(
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []string{"mcp:workspace:write"}}},
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []string{"mcp:workspace:read"}}},
	)
	if !res.Valid || res.MaxTier != TierTighten {
		t.Fatalf("implication narrowing allowed_mcp_scopes = (Valid=%v, MaxTier=%d), want (true, TierTighten)", res.Valid, res.MaxTier)
	}
	res = ClassifyConfigPatch(
		map[string]any{"capabilities": map[string]any{"denied_mcp_scopes": []string{"mcp:vcs:write"}}},
		map[string]any{"capabilities": map[string]any{"denied_mcp_scopes": []string{"mcp:vcs:read"}}},
	)
	if !res.Valid || res.MaxTier != TierTighten {
		t.Fatalf("upward deny tightening denied_mcp_scopes = (Valid=%v, MaxTier=%d), want (true, TierTighten)", res.Valid, res.MaxTier)
	}

	// 6. Unknown or malformed scope IDs MUST fail validation (Valid=false) and NEVER classify as TierTighten,
	// even under AutoApproveTier2 (preventing silent fail-closed lockout poisoning).
	res = ClassifyConfigPatchWithOptions(
		map[string]any{"capabilities": map[string]any{}},
		map[string]any{"capabilities": map[string]any{"allowed_mcp_scopes": []any{"mcp:bogus:scope"}}},
		ClassifyOptions{SecretMode: SecretModeBlock, AutoApproveTier2: true},
	)
	if res.Valid || res.MaxTier == TierTighten || len(res.Errors) == 0 {
		t.Fatalf("unknown allowed_mcp_scopes must set Valid=false and never TierTighten, got %+v", res)
	}
	res = ClassifyConfigPatchWithOptions(
		map[string]any{"capabilities": map[string]any{}},
		map[string]any{"capabilities": map[string]any{"denied_mcp_scopes": []any{"mcp:unknown:deny"}}},
		ClassifyOptions{SecretMode: SecretModeBlock, AutoApproveTier2: true},
	)
	if res.Valid || res.MaxTier == TierTighten || len(res.Errors) == 0 {
		t.Fatalf("unknown denied_mcp_scopes must set Valid=false and never TierTighten, got %+v", res)
	}

	// 7. Verify CanonicalMCPScopeImplies covers all 19 RFC-0034 atomic scopes.
	if got := CanonicalMCPScopeImplies(); len(got) != 19 {
		t.Fatalf("CanonicalMCPScopeImplies len = %d, want 19", len(got))
	}
}
