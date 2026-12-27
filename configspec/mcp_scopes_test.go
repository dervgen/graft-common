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
}
