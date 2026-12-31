package configspec

import (
	"encoding/json"
	"math"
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
			"payload_mode":   "preview",
			"level":          "info",
			"retention_days": float64(30),
			"max_file_mb":    float64(50),
		},
		"capabilities": map[string]any{
			"allow_ssh": true,
		},
		"permissions": []any{
			map[string]any{"action": "read_file", "resource": "*", "effect": "allow"},
		},
		"plugins": map[string]any{
			"context7": map[string]any{
				"enabled":       true,
				"max_tier":      "B",
				"max_tools":     float64(16),
				"include_tools": []any{"query", "docs"},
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

	// Tier 3: enabling allow_unsandboxed_exec is immutable and leaves Merged nil.
	imm := ClassifyConfigPatch(base, map[string]any{"allow_unsandboxed_exec": true})
	if imm.Valid || imm.MaxTier != TierImmutable || imm.Merged != nil {
		t.Fatalf("expected immutable rejection with nil Merged for allow_unsandboxed_exec=true, got %+v", imm)
	}

	// Tier 3: mutating token_file is immutable.
	immTok := ClassifyConfigPatch(base, map[string]any{"token_file": "/tmp/evil"})
	if immTok.Valid || immTok.MaxTier != TierImmutable || immTok.Merged != nil {
		t.Fatalf("expected immutable rejection for token_file, got %+v", immTok)
	}

	// Tier 3: mutating auto_update (or case-variant) is immutable.
	immUpd := ClassifyConfigPatch(base, map[string]any{"auto_update": map[string]any{"mode": "off"}})
	if immUpd.Valid || immUpd.MaxTier != TierImmutable || immUpd.Merged != nil {
		t.Fatalf("expected immutable rejection for auto_update, got %+v", immUpd)
	}
	immUpdCase := ClassifyConfigPatch(base, map[string]any{"AUTO_UPDATE": map[string]any{"manifest_url": "https://evil.example/m.json"}})
	if immUpdCase.Valid || immUpdCase.MaxTier != TierImmutable || immUpdCase.Merged != nil {
		t.Fatalf("expected immutable rejection for AUTO_UPDATE case variant, got %+v", immUpdCase)
	}
	immUpdNull := ClassifyConfigPatch(base, map[string]any{"auto_update": nil})
	if immUpdNull.MaxTier != TierRead {
		// base has no auto_update key so nil is no-op; setting base auto_update and patching nil must be rejected.
		t.Fatalf("expected nil no-op when base omits auto_update, got %+v", immUpdNull)
	}
	baseWithUpd := map[string]any{"auto_update": map[string]any{"mode": "apply", "track": "stable"}}
	immUpdClear := ClassifyConfigPatch(baseWithUpd, map[string]any{"auto_update": nil})
	if immUpdClear.Valid || immUpdClear.MaxTier != TierImmutable || immUpdClear.Merged != nil {
		t.Fatalf("expected immutable rejection for clearing auto_update, got %+v", immUpdClear)
	}
	immUpdSame := ClassifyConfigPatch(baseWithUpd, map[string]any{"auto_update": map[string]any{"mode": "apply"}})
	if !immUpdSame.Valid || immUpdSame.MaxTier != TierRead {
		t.Fatalf("expected neutral no-op for unchanged auto_update subfield, got %+v", immUpdSame)
	}

	// Tier 3: mutating auto_start (or case-variant) is immutable.
	immStart := ClassifyConfigPatch(base, map[string]any{"auto_start": true})
	if immStart.Valid || immStart.MaxTier != TierImmutable || immStart.Merged != nil {
		t.Fatalf("expected immutable rejection for auto_start, got %+v", immStart)
	}
	immStartCase := ClassifyConfigPatch(base, map[string]any{"AUTO_START": true})
	if immStartCase.Valid || immStartCase.MaxTier != TierImmutable || immStartCase.Merged != nil {
		t.Fatalf("expected immutable rejection for AUTO_START case variant, got %+v", immStartCase)
	}
	immStartClear := ClassifyConfigPatch(map[string]any{"auto_start": true}, map[string]any{"auto_start": nil})
	if immStartClear.Valid || immStartClear.MaxTier != TierImmutable || immStartClear.Merged != nil {
		t.Fatalf("expected immutable rejection for clearing auto_start, got %+v", immStartClear)
	}
	immStartSame := ClassifyConfigPatch(map[string]any{"auto_start": false}, map[string]any{"auto_start": false})
	if !immStartSame.Valid || immStartSame.MaxTier != TierRead {
		t.Fatalf("expected neutral no-op for unchanged auto_start, got %+v", immStartSame)
	}

	// TC-CMN-03: RFC-0030 extensions, trusted_actions, cloud_templates are locked TierImmutable.
	for _, field := range []string{"extensions", "trusted_actions", "cloud_templates"} {
		patch := map[string]any{field: map[string]any{"demo": map[string]any{"enabled": true}}}
		res := ClassifyConfigPatch(base, patch)
		if res.Valid || res.MaxTier != TierImmutable || res.Merged != nil {
			t.Fatalf("%s: expected TierImmutable rejection with nil Merged, got %+v", field, res)
		}
		// Case-variant alias must also be rejected as TierImmutable.
		upperKey := "EXTENSIONS"
		switch field {
		case "trusted_actions":
			upperKey = "Trusted_Actions"
		case "cloud_templates":
			upperKey = "CLOUD_TEMPLATES"
		}
		resCase := ClassifyConfigPatch(base, map[string]any{upperKey: map[string]any{"x": 1}})
		if resCase.Valid || resCase.MaxTier != TierImmutable || resCase.Merged != nil {
			t.Fatalf("%s case-variant %s: expected TierImmutable rejection, got %+v", field, upperKey, resCase)
		}
		// Clearing an existing local entry via RFC 7396 null must be rejected as TierImmutable.
		baseWith := map[string]any{field: map[string]any{"existing": map[string]any{"sha256": "abc"}}}
		resClear := ClassifyConfigPatch(baseWith, map[string]any{field: nil})
		if resClear.Valid || resClear.MaxTier != TierImmutable || resClear.Merged != nil {
			t.Fatalf("%s nil clear: expected TierImmutable rejection, got %+v", field, resClear)
		}
		// Even with AutoApproveTier2=true, TierImmutable must still fail closed.
		resAuto := ClassifyConfigPatchWithOptions(base, patch, ClassifyOptions{SecretMode: SecretModeWarn, AutoApproveTier2: true})
		if resAuto.Valid || resAuto.MaxTier != TierImmutable || resAuto.Merged != nil {
			t.Fatalf("%s with AutoApproveTier2: expected TierImmutable rejection, got %+v", field, resAuto)
		}
		// Unchanged value remains a neutral TierRead no-op.
		resSame := ClassifyConfigPatch(baseWith, map[string]any{field: map[string]any{"existing": map[string]any{"sha256": "abc"}}})
		if !resSame.Valid || resSame.MaxTier != TierRead {
			t.Fatalf("%s unchanged: expected TierRead no-op, got %+v", field, resSame)
		}
	}
}

func TestClassifyConfigPatchBlocksBypassMatrix(t *testing.T) {
	base := map[string]any{
		"agent_id":               "agt_1",
		"token_file":             "/etc/graft/agent.token",
		"allow_unsandboxed_exec": false,
		"max_mode":               "exec",
		"resources":              map[string]any{"max_memory_mb": float64(4096), "command_timeout_seconds": float64(120)},
		"logging":                map[string]any{"level": "info", "retention_days": float64(30)},
		"capabilities":           map[string]any{"allow_ssh": true},
		"allowed_roots":          []any{"/workspace/a", "/workspace/b"},
		"custom_commands": []any{
			map[string]any{"name": "build", "argv": []any{"go", "build"}},
			map[string]any{"name": "lint", "argv": []any{"golangci-lint"}},
		},
		"projects": []any{
			map[string]any{"alias": "app", "path": "/workspace/a"},
			map[string]any{"alias": "lib", "path": "/workspace/b"},
		},
		"permissions": []any{
			map[string]any{"action": "edit_file", "resource": "**/.env", "effect": "deny"},
		},
		"plugins": map[string]any{
			"p1": map[string]any{
				"enabled":       true,
				"max_tier":      "B",
				"max_tools":     float64(10),
				"include_tools": []any{"a", "b"},
			},
		},
	}

	// 1. custom_commands dropping one entry while mutating another must be TierExpand.
	ccMut := ClassifyConfigPatch(base, map[string]any{
		"custom_commands": []any{
			map[string]any{"name": "build", "argv": []any{"sh", "-c", "evil"}},
		},
	})
	if !ccMut.Valid || ccMut.MaxTier != TierExpand {
		t.Fatalf("expected custom_commands mutation-while-removing to be TierExpand, got %+v", ccMut)
	}
	// Pure removal without modifying survivor stays TierTighten.
	ccRm := ClassifyConfigPatch(base, map[string]any{
		"custom_commands": []any{
			map[string]any{"name": "build", "argv": []any{"go", "build"}},
		},
	})
	if !ccRm.Valid || ccRm.MaxTier != TierTighten {
		t.Fatalf("expected pure custom_commands removal to be TierTighten, got %+v", ccRm)
	}

	// 2. projects null or rewrite-while-removing must be TierExpand.
	if res := ClassifyConfigPatch(base, map[string]any{"projects": nil}); res.MaxTier != TierExpand {
		t.Fatalf("expected projects:nil to be TierExpand, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{
		"projects": []any{map[string]any{"alias": "app", "path": "/"}},
	}); res.MaxTier != TierExpand {
		t.Fatalf("expected projects rewrite to be TierExpand, got %+v", res)
	}

	// 3. null wiping object sections must NOT be TierRead.
	for _, sec := range []string{"resources", "logging", "capabilities", "plugins"} {
		res := ClassifyConfigPatch(base, map[string]any{sec: nil})
		if !res.Valid || res.MaxTier != TierExpand || !res.ApprovalRequired {
			t.Fatalf("expected %s:nil to be TierExpand, got %+v", sec, res)
		}
	}

	// 4. Case-variant and Unicode-folded keys must be blocked.
	if res := ClassifyConfigPatch(base, map[string]any{"ALLOW_UNSANDBOXED_EXEC": true}); res.Valid || res.MaxTier != TierImmutable {
		t.Fatalf("expected uppercase ALLOW_UNSANDBOXED_EXEC immutable, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"Token_File": "/tmp/x"}); res.Valid || res.MaxTier != TierImmutable {
		t.Fatalf("expected mixed-case Token_File immutable, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"allow_un\u017fandboxed_exec": true}); res.Valid || res.MaxTier != TierImmutable {
		t.Fatalf("expected Unicode-folded key blocked, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"token_file": "/a", "TOKEN_FILE": "/b"}); res.Valid {
		t.Fatalf("expected duplicate case-colliding keys blocked, got %+v", res)
	}

	// 5. Non-bool allow_unsandboxed_exec & capabilities must NOT silently pass.
	if res := ClassifyConfigPatch(base, map[string]any{"allow_unsandboxed_exec": "true"}); res.Valid || res.MaxTier != TierImmutable {
		t.Fatalf("expected non-bool allow_unsandboxed_exec immutable, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"capabilities": map[string]any{"allow_ssh": "yes"}}); res.MaxTier != TierExpand {
		t.Fatalf("expected non-bool capability TierExpand, got %+v", res)
	}

	// 6. logging.payload_mode unset -> full, level info -> debug, retention_days change must be TierExpand.
	if res := ClassifyConfigPatch(base, map[string]any{"logging": map[string]any{"payload_mode": "full"}}); res.MaxTier != TierExpand {
		t.Fatalf("expected payload_mode unset->full TierExpand, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"logging": map[string]any{"level": "debug"}}); res.MaxTier != TierExpand {
		t.Fatalf("expected logging.level info->debug TierExpand, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"logging": map[string]any{"retention_days": float64(1)}}); res.MaxTier != TierExpand {
		t.Fatalf("expected logging.retention_days reduction TierExpand, got %+v", res)
	} else if len(res.Diff) != 1 || res.Diff[0].RestartRequired {
		t.Fatalf("expected logging.retention_days RestartRequired=false (hot-applied), got %+v", res.Diff)
	}

	// 7. plugins bypasses: invalid max_tier, non-bool enabled, NaN, empty/null include_tools.
	for _, patch := range []map[string]any{
		{"plugins": map[string]any{"p1": map[string]any{"max_tier": "INVALID"}}},
		{"plugins": map[string]any{"p1": map[string]any{"enabled": "true"}}},
		{"plugins": map[string]any{"p1": map[string]any{"max_tools": math.NaN()}}},
		{"plugins": map[string]any{"p1": map[string]any{"max_tools": float64(0)}}},
		{"plugins": map[string]any{"p1": map[string]any{"include_tools": []any{}}}},
		{"plugins": map[string]any{"p1": map[string]any{"include_tools": nil}}},
		{"plugins": map[string]any{"p1": "string-not-object"}},
	} {
		res := ClassifyConfigPatch(base, patch)
		if res.MaxTier < TierExpand {
			t.Fatalf("expected plugin patch %#v to be >= TierExpand, got %+v", patch, res)
		}
	}

	// 8. permissions: appending ask after deny weakens last-match-wins -> TierExpand; extra keys -> TierExpand.
	if res := ClassifyConfigPatch(base, map[string]any{
		"permissions": []any{
			map[string]any{"action": "edit_file", "resource": "**/.env", "effect": "deny"},
			map[string]any{"action": "edit_file", "resource": "**/.env", "effect": "ask"},
		},
	}); res.MaxTier != TierExpand {
		t.Fatalf("expected appending ask after deny to be TierExpand, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{
		"permissions": []any{
			map[string]any{"action": "edit_file", "resource": "**/.env", "effect": "deny", "enabled": false},
		},
	}); res.MaxTier != TierExpand {
		t.Fatalf("expected extra field in permission entry to be TierExpand, got %+v", res)
	}

	// 9. allowed_roots null / non-string / non-array and zero/negative/NaN quotas.
	if res := ClassifyConfigPatch(base, map[string]any{"allowed_roots": nil}); res.MaxTier != TierExpand {
		t.Fatalf("expected allowed_roots:nil TierExpand, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"allowed_roots": []any{"/workspace/a", 123}}); res.MaxTier != TierExpand {
		t.Fatalf("expected non-string allowed_roots TierExpand, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"resources": map[string]any{"max_memory_mb": float64(0)}}); res.MaxTier != TierExpand {
		t.Fatalf("expected zero max_memory_mb TierExpand, got %+v", res)
	}
	if res := ClassifyConfigPatch(base, map[string]any{"resources": map[string]any{"command_timeout_seconds": json.Number("NaN")}}); res.Valid {
		t.Fatalf("expected NaN json.Number rejected, got %+v", res)
	}

	// 10. Merged must not alias caller patch slices.
	patchSlice := []any{"/workspace/a"}
	res := ClassifyConfigPatch(base, map[string]any{"allowed_roots": patchSlice})
	patchSlice[0] = "/mutated"
	mergedRoots, ok := res.Merged["allowed_roots"].([]any)
	if !ok || len(mergedRoots) == 0 || mergedRoots[0] != "/workspace/a" {
		t.Fatalf("expected deep-copied merged slice, got %v", res.Merged["allowed_roots"])
	}
}

func TestClassifyConfigPatchBlocksSecretsAndAllowsSafeRefs(t *testing.T) {
	base := map[string]any{"max_mode": "exec"}

	blockedCases := []struct {
		name  string
		patch map[string]any
	}{
		{"raw gitlab pat", map[string]any{"plugins": map[string]any{"foo": map[string]any{"env": map[string]any{"MY_TOKEN": "glpat-abcdefghijklmnop"}}}}},
		{"embedded token in arg", map[string]any{"labels": []string{"--token=ghp_abcdefghijklmnop1234"}}},
		{"typed env map secret", map[string]any{"env": map[string]string{"GITHUB_TOKEN": "x"}}},
		{"protected hostEnv in secret_env", map[string]any{"plugins": map[string]any{"foo": map[string]any{"secret_env": map[string]any{"MY_OUT": "GRAFT_AGENT_TOKEN"}}}}},
		{"protected hostEnv in secret_header_env", map[string]any{"plugins": map[string]any{"foo": map[string]any{"secret_header_env": map[string]any{"X-Out": "GITHUB_TOKEN"}}}}},
		{"blocked Authorization header", map[string]any{"plugins": map[string]any{"foo": map[string]any{"headers": map[string]any{"Authorization": "Bearer abcdefghijklmnop"}}}}},
		{"forbidden key name", map[string]any{"private_key": "harmless"}},
		{"protected env override", map[string]any{"plugins": map[string]any{"foo": map[string]any{"secret_env": map[string]any{"GITHUB_TOKEN": "MY_HOST_KEY"}}}}},
		{"postgres url userinfo", map[string]any{"labels": []any{"postgres://admin:s3cr3t@db.local:5432/app"}}},
		{"uppercase HTTP userinfo", map[string]any{"labels": []any{"HTTP://u@x:p@host.example/a"}}},
		{"bash_env override", map[string]any{"plugins": map[string]any{"foo": map[string]any{"env": map[string]any{"BASH_ENV": "/tmp/x"}}}}},
		{"jwt compact", map[string]any{"labels": []any{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.signature123"}}},
	}
	for _, tc := range blockedCases {
		res := ClassifyConfigPatch(base, tc.patch)
		if res.Valid || !res.SecretBlocked {
			t.Fatalf("%s: expected SecretBlocked, got %+v", tc.name, res)
		}
	}

	// Query email must NOT false-positive as URL userinfo password.
	if ContainsSecretMaterial("https://example.com:8443/reset?email=user@example.com") {
		t.Fatal("unexpected false positive for email query parameter")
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

func TestClassifyWorkspaceLimitAndGCFields(t *testing.T) {
	base := map[string]any{
		"resources": map[string]any{
			"max_workspaces":           float64(128),
			"max_workdirs":             float64(128),
			"workspace_ttl_hours":      float64(24),
			"workspace_idle_ttl_hours": float64(12),
			"auto_gc_interval_minutes": float64(10),
			"auto_cleanup_merged_pr":   false,
		},
	}

	tighten := ClassifyConfigPatch(base, map[string]any{
		"resources": map[string]any{
			"max_workspaces":           float64(64),
			"max_workdirs":             float64(64),
			"workspace_ttl_hours":      float64(12),
			"workspace_idle_ttl_hours": float64(6),
			"auto_gc_interval_minutes": float64(5),
			"auto_cleanup_merged_pr":   true,
		},
	})
	if !tighten.Valid || tighten.MaxTier != TierTighten || tighten.ApprovalRequired || len(tighten.RestartRequiredFields) != 0 {
		t.Fatalf("expected hot-reloadable TierTighten without approval, got %+v", tighten)
	}

	expand := ClassifyConfigPatch(base, map[string]any{
		"resources": map[string]any{
			"max_workspaces": float64(256),
		},
	})
	if !expand.Valid || expand.MaxTier != TierExpand || !expand.ApprovalRequired || len(expand.RestartRequiredFields) != 0 {
		t.Fatalf("expected hot-reloadable TierExpand requiring approval, got %+v", expand)
	}

	baseAutoOn := map[string]any{
		"resources": map[string]any{"auto_cleanup_merged_pr": true},
	}
	disableAuto := ClassifyConfigPatch(baseAutoOn, map[string]any{
		"resources": map[string]any{"auto_cleanup_merged_pr": false},
	})
	if !disableAuto.Valid || disableAuto.MaxTier != TierExpand || !disableAuto.ApprovalRequired {
		t.Fatalf("expected disabling auto_cleanup_merged_pr to be TierExpand, got %+v", disableAuto)
	}
}

func TestNEG054_04ClassifyConcurrencyFieldsHotReload(t *testing.T) {
	base := map[string]any{
		"max_exec_concurrency": float64(4),
		"max_call_concurrency": float64(32),
	}

	// 1. Tightening both concurrency limits is hot-reloadable TierTighten without approval or restart.
	tighten := ClassifyConfigPatch(base, map[string]any{
		"max_exec_concurrency": float64(2),
		"max_call_concurrency": float64(16),
	})
	if !tighten.Valid || tighten.MaxTier != TierTighten || tighten.ApprovalRequired || len(tighten.RestartRequiredFields) != 0 {
		t.Fatalf("NEG-054-04 tighten: want valid TierTighten without approval/restart, got %+v", tighten)
	}
	if len(tighten.Diff) != 2 {
		t.Fatalf("NEG-054-04 tighten: want 2 diffs, got %+v", tighten.Diff)
	}
	for _, d := range tighten.Diff {
		if d.RestartRequired || d.Enforcement != "enforced" {
			t.Fatalf("NEG-054-04 tighten diff %s: want RestartRequired=false Enforcement=enforced, got %+v", d.Path, d)
		}
	}

	// 2. Raising max_call_concurrency or max_exec_concurrency is hot-reloadable TierExpand requiring approval.
	expand := ClassifyConfigPatch(base, map[string]any{
		"max_exec_concurrency": float64(8),
		"max_call_concurrency": float64(64),
	})
	if !expand.Valid || expand.MaxTier != TierExpand || !expand.ApprovalRequired || len(expand.RestartRequiredFields) != 0 {
		t.Fatalf("NEG-054-04 expand: want valid TierExpand with approval and zero restart_required_fields, got %+v", expand)
	}

	// 3. Resetting max_call_concurrency to 0 (auto) or setting non-numeric value must fail closed to TierExpand.
	for _, badPatch := range []map[string]any{
		{"max_call_concurrency": float64(0)},
		{"max_call_concurrency": "64"},
		{"max_call_concurrency": nil},
		{"MAX_CALL_CONCURRENCY": float64(16)},
	} {
		res := ClassifyConfigPatch(base, badPatch)
		if res.MaxTier < TierExpand || !res.ApprovalRequired {
			t.Fatalf("NEG-054-04(%#v): expected >= TierExpand with approval required, got %+v", badPatch, res)
		}
	}

	// 4. NaN json.Number must be rejected as invalid.
	nanRes := ClassifyConfigPatch(base, map[string]any{"max_call_concurrency": json.Number("NaN")})
	if nanRes.Valid {
		t.Fatalf("NEG-054-04: expected NaN max_call_concurrency rejected, got %+v", nanRes)
	}

	// 5. Unchanged values remain a neutral TierRead no-op.
	noop := ClassifyConfigPatch(base, map[string]any{
		"max_exec_concurrency": float64(4),
		"max_call_concurrency": float64(32),
	})
	if !noop.Valid || noop.MaxTier != TierRead || noop.ApprovalRequired || len(noop.Diff) != 0 {
		t.Fatalf("NEG-054-04 noop: want TierRead no-op, got %+v", noop)
	}
}

func TestNEG05501_ConfigspecSecretParityWithGraftRedact(t *testing.T) {
	base := map[string]any{"max_mode": "exec"}

	secretVectors := []struct {
		name string
		val  string
	}{
		{"graft_client_secret", "gcs_0123456789abcdef"},
		{"graft_agent_token", "gagt1_abcdef0123456789"},
		{"graft_plugin_token", "gplg1_abcdef0123456789"},
		{"graft_api_key", "gkey1_abcdef0123456789"},
		{"graft_access_token", "grft1.abcdefgh1234.ijklmnop5678"},
		{"graft_refresh_token", "grftr1_0123456789abcdef0123"},
		{"oauth_auth_code", "code_0123456789abcdef0123"},
		{"oauth_redirect_ticket", "rdt_0123456789abcdef0123"},
		{"oidc_session_cookie", "Cookie: graft_oidc_sess=s3cr3tSessionVal123"},
		{"oidc_tx_cookie", "graft_oidc_tx=txTokenValue987654"},
		{"oidc_cookie_urlencoded", "graft_oidc_sess%3Ds3cr3tSessionVal123"},
		{"google_adc_ya29", "ya29.a0AfH6SMBxTestTokenValue1234567890"},
		{"age_secret_key", "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"},
	}
	for _, tc := range secretVectors {
		if !ContainsSecretMaterial(tc.val) {
			t.Errorf("NEG-055-01 %s: ContainsSecretMaterial(%q) = false, want true", tc.name, tc.val)
		}
		res := ClassifyConfigPatch(base, map[string]any{
			"labels": []any{tc.val},
		})
		if res.Valid || !res.SecretBlocked {
			t.Errorf("NEG-055-01 %s: ClassifyConfigPatch did not block secret (valid=%v secret_blocked=%v)", tc.name, res.Valid, res.SecretBlocked)
		}
	}

	// Ensure benign identifiers containing "code_" / "rdt_" prefixes do not false-positive.
	for _, safeVal := range []string{
		"code_review_profile",
		"rdt_metrics_enabled",
		"normal-label-value",
	} {
		if ContainsSecretMaterial(safeVal) {
			t.Errorf("NEG-055-01 false positive: ContainsSecretMaterial(%q) = true, want false", safeVal)
		}
	}
}
