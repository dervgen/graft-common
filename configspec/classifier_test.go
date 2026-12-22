package configspec

import (
	"testing"
)

func TestClassifyConfigPatchTiers(t *testing.T) {
	base := map[string]any{
		"agent_id":               "agt_1",
		"console_url":            "https://graft.example.com",
		"token_file":             "/etc/graft/agent.token",
		"max_mode":               "exec",
		"allow_unsandboxed_exec": false,
		"max_exec_concurrency":   float64(4),
		"resources": map[string]any{
			"max_memory_mb":           float64(4096),
			"tmpfs_mb":                float64(1024),
			"max_disk_gb":             float64(40),
			"command_timeout_seconds": float64(300),
		},
		"logging": map[string]any{
			"payload_mode": "preview",
			"level":        "info",
		},
		"capabilities": map[string]any{
			"allow_ssh": true,
		},
		"permissions": []any{
			map[string]any{"action": "read_file", "resource": "*", "effect": "allow"},
		},
		"plugins": map[string]any{
			"context7": map[string]any{
				"enabled":   true,
				"max_tier":  "B",
				"max_tools": float64(16),
			},
		},
	}

	// Tier 1: tightening memory, mode, capability, appending deny rule, disabling plugin.
	tighten := ClassifyConfigPatch(base, map[string]any{
		"max_mode":             "write",
		"max_exec_concurrency": float64(2),
		"resources":            map[string]any{"max_memory_mb": float64(2048)},
		"capabilities":         map[string]any{"allow_ssh": false},
		"permissions": []any{
			map[string]any{"action": "read_file", "resource": "*", "effect": "allow"},
			map[string]any{"action": "edit_file", "resource": "**/.env", "effect": "deny"},
		},
		"plugins": map[string]any{
			"context7": map[string]any{"enabled": false},
		},
	})
	if !tighten.Valid || tighten.MaxTier != TierTighten || tighten.ApprovalRequired {
		t.Fatalf("expected valid TierTighten without approval, got %+v", tighten)
	}

	// Tier 2: raising memory and appending allow rule.
	expand := ClassifyConfigPatch(base, map[string]any{
		"resources": map[string]any{"max_memory_mb": float64(8192)},
	})
	if !expand.Valid || expand.MaxTier != TierExpand || !expand.ApprovalRequired {
		t.Fatalf("expected valid TierExpand requiring approval, got %+v", expand)
	}

	// Tier 2: unknown top-level key fails closed to approval required.
	unknown := ClassifyConfigPatch(base, map[string]any{"future_flag": true})
	if !unknown.Valid || unknown.MaxTier != TierExpand || !unknown.ApprovalRequired {
		t.Fatalf("expected unknown key to require TierExpand approval, got %+v", unknown)
	}

	// Tier 3: enabling allow_unsandboxed_exec is immutable.
	imm := ClassifyConfigPatch(base, map[string]any{"allow_unsandboxed_exec": true})
	if imm.Valid || imm.MaxTier != TierImmutable {
		t.Fatalf("expected immutable rejection for allow_unsandboxed_exec=true, got %+v", imm)
	}

	// Tier 3: mutating token_file is immutable.
	immTok := ClassifyConfigPatch(base, map[string]any{"token_file": "/tmp/evil"})
	if immTok.Valid || immTok.MaxTier != TierImmutable {
		t.Fatalf("expected immutable rejection for token_file, got %+v", immTok)
	}
}

func TestClassifyConfigPatchBlocksSecretsAndAllowsSafeRefs(t *testing.T) {
	base := map[string]any{"max_mode": "exec"}

	// Raw GitLab PAT blocked.
	pat := ClassifyConfigPatch(base, map[string]any{
		"plugins": map[string]any{
			"foo": map[string]any{
				"env": map[string]any{"MY_TOKEN": "glpat-abcdefghijklmnop"},
			},
		},
	})
	if pat.Valid || !pat.SecretBlocked {
		t.Fatalf("expected raw GitLab PAT to be blocked, got %+v", pat)
	}

	// Forbidden key name blocked.
	keyName := ClassifyConfigPatch(base, map[string]any{"private_key": "harmless"})
	if keyName.Valid || !keyName.SecretBlocked {
		t.Fatalf("expected forbidden key name to be blocked, got %+v", keyName)
	}

	// Protected env override blocked.
	protEnv := ClassifyConfigPatch(base, map[string]any{
		"plugins": map[string]any{
			"foo": map[string]any{
				"secret_env": map[string]any{"GITHUB_TOKEN": "MY_HOST_KEY"},
			},
		},
	})
	if protEnv.Valid || !protEnv.SecretBlocked {
		t.Fatalf("expected protected env override to be blocked, got %+v", protEnv)
	}

	// Safe secret_env reference allowed (and classified as TierExpand because it adds env binding).
	safeRef := ClassifyConfigPatch(base, map[string]any{
		"plugins": map[string]any{
			"context7": map[string]any{
				"secret_env": map[string]any{"CONTEXT7_API_KEY": "HOST_CONTEXT7_KEY"},
			},
		},
	})
	if !safeRef.Valid || safeRef.SecretBlocked || safeRef.MaxTier != TierExpand {
		t.Fatalf("expected safe secret_env ref to be valid TierExpand, got %+v", safeRef)
	}
}
