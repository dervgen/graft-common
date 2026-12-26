package configspec

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClassifyConfigPatchWithOptionsWarnMode(t *testing.T) {
	base := map[string]any{"max_mode": "exec"}

	patch := map[string]any{
		"max_mode": "exec",
		"plugins": map[string]any{
			"figma": map[string]any{
				"env": map[string]any{
					"FIGMA_TOKEN": "ghp_1234567890abcdef1234",
				},
				"headers": map[string]any{
					"Authorization": "Bearer supersecretvalue123",
				},
			},
		},
		"private_key": "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
		"labels":      []any{"postgres://admin:s3cr3t@db.local:5432/app"},
	}

	// Default block mode still rejects.
	blocked := ClassifyConfigPatch(base, patch)
	if blocked.Valid || !blocked.SecretBlocked || blocked.Merged != nil {
		t.Fatalf("expected default block mode to reject, got %+v", blocked)
	}

	// Warn mode allows patch, emits structured findings & warnings without leaking plaintext.
	warned := ClassifyConfigPatchWithOptions(base, patch, ClassifyOptions{
		SecretMode:       SecretModeWarn,
		AutoApproveTier2: true,
	})
	if !warned.Valid || warned.SecretBlocked || warned.ApprovalRequired {
		t.Fatalf("expected warn mode with AutoApproveTier2 to succeed without approval, got %+v", warned)
	}
	if len(warned.SecretFindings) < 4 {
		t.Fatalf("expected >=4 secret findings, got %+v", warned.SecretFindings)
	}
	if len(warned.Warnings) < 2 {
		t.Fatalf("expected plaintext + tier2 warnings, got %+v", warned.Warnings)
	}
	for _, f := range warned.SecretFindings {
		if strings.Contains(f.MaskedPreview, "1234567890") ||
			strings.Contains(f.MaskedPreview, "supersecretvalue123") ||
			strings.Contains(f.MaskedPreview, "s3cr3t") ||
			strings.Contains(f.MaskedPreview, "BEGIN RSA") {
			t.Fatalf("finding preview leaked raw secret: %+v", f)
		}
	}
	diffJSON, err := json.Marshal(warned.Diff)
	if err != nil {
		t.Fatalf("marshal diff: %v", err)
	}
	for _, leaked := range []string{"1234567890", "supersecretvalue123", "s3cr3t", "BEGIN RSA"} {
		if strings.Contains(string(diffJSON), leaked) {
			t.Fatalf("plan.Diff leaked raw secret %q: %s", leaked, diffJSON)
		}
	}

	// Protected host/loader env keys remain hard-blocked even in warn mode.
	protCases := []map[string]any{
		{"plugins": map[string]any{"p": map[string]any{"env": map[string]any{"LD_PRELOAD": "/tmp/evil.so"}}}},
		{"plugins": map[string]any{"p": map[string]any{"secret_env": map[string]any{"MY_OUT": "GRAFT_AGENT_TOKEN"}}}},
		{"plugins": map[string]any{"p": map[string]any{"env": map[string]any{"BASH_ENV": "/tmp/x"}}}},
	}
	for _, pc := range protCases {
		res := ClassifyConfigPatchWithOptions(base, pc, ClassifyOptions{SecretMode: SecretModeWarn, AutoApproveTier2: true})
		if res.Valid || !res.SecretBlocked || res.MaxTier != TierImmutable || res.Merged != nil {
			t.Fatalf("expected protected env %v to remain blocked in warn mode, got %+v", pc, res)
		}
	}

	// Tier-3 immutable host fields remain hard-blocked even with AutoApproveTier2.
	imm := ClassifyConfigPatchWithOptions(base, map[string]any{"allow_unsandboxed_exec": true}, ClassifyOptions{
		SecretMode:       SecretModeWarn,
		AutoApproveTier2: true,
	})
	if imm.Valid || imm.MaxTier != TierImmutable || imm.Merged != nil {
		t.Fatalf("expected Tier 3 immutable rejection even with AutoApproveTier2, got %+v", imm)
	}
}

func TestStripSecretsForPersistencePassesValidateNoSecrets(t *testing.T) {
	patch := map[string]any{
		"max_mode":    "exec",
		"private_key": "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
		"labels":      []any{"ok", "https://user:pass@example.com/path", "token=glpat-abcdefghijklmnop"},
		"plugins": map[string]any{
			"figma": map[string]any{
				"secret_env": map[string]any{"FIGMA_KEY": "HOST_FIGMA_KEY"},
				"env": map[string]any{
					"MY_FLAG":    "normal",
					"API_KEY":    "sk-proj-1234567890abcdefghij",
					"OTHER_DATA": "ghp_1234567890abcdef1234",
				},
				"headers": map[string]any{
					"Authorization": "Bearer abcdefghijklmnop",
					"X-Custom":      "ok",
				},
			},
		},
	}
	stripped, findings, err := StripSecretsForPersistence(patch)
	if err != nil {
		t.Fatalf("StripSecretsForPersistence failed: %v", err)
	}
	if len(findings) < 5 {
		t.Fatalf("expected >=5 findings, got %+v", findings)
	}
	if err := ValidateNoSecrets(stripped); err != nil {
		t.Fatalf("stripped patch must pass ValidateNoSecrets, got %v (stripped=%#v)", err, stripped)
	}
	if _, exists := stripped["private_key"]; exists {
		t.Fatalf("expected forbidden key private_key deleted, got %#v", stripped)
	}
	labels, ok := stripped["labels"].([]any)
	if !ok || len(labels) < 3 {
		t.Fatalf("expected labels slice of len>=3, got %#v", stripped["labels"])
	}
	if labels[0] != "ok" {
		t.Fatalf("expected non-secret label preserved, got %v", labels[0])
	}
	lbl1, ok := labels[1].(string)
	if !ok || strings.Contains(lbl1, "pass") {
		t.Fatalf("expected URL password stripped, got %v", labels[1])
	}
	if labels[2] != RedactedPlaintextPlaceholder {
		t.Fatalf("expected token label redacted, got %v", labels[2])
	}
}

func TestMaskSecretAndRedactURLUserinfo(t *testing.T) {
	if got := MaskSecretValue("short"); got != "****" {
		t.Fatalf("short mask mismatch: %q", got)
	}
	if got := MaskSecretValue("ghp_1234567890abcd"); got != "ghp_****abcd" {
		t.Fatalf("prefix mask mismatch: %q", got)
	}
	red, had := RedactURLUserinfo("https://alice:hunter2@proxy.example.com:8443/path")
	if !had || strings.Contains(red, "hunter2") || !strings.Contains(red, "proxy.example.com:8443/path") {
		t.Fatalf("unexpected RedactURLUserinfo result: red=%q had=%v", red, had)
	}
	clean, had2 := RedactURLUserinfo("https://proxy.example.com:8443/reset?email=user@example.com")
	if had2 || clean != "https://proxy.example.com:8443/reset?email=user@example.com" {
		t.Fatalf("unexpected false positive: clean=%q had=%v", clean, had2)
	}
}
