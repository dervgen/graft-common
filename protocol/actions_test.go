package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestUpdateStatusSummaryRoundTripAndSanitize(t *testing.T) {
	hb := AgentHeartbeatRequest{
		Version: "0.12.0",
		UpdateStatus: &UpdateStatusSummary{
			Phase:         "staging",
			TargetVersion: "v0.12.0",
			LastErrorCode: "E_NONE",
			FailedCount:   2,
		},
		ActionDescriptors: []ActionDescriptor{
			{
				ActionID:      "repo:deploy-staging",
				Category:      "deploy",
				BaseTier:      "B",
				Source:        "repo_playbook",
				DefaultDryRun: true,
				ParamTierOverrides: map[string]map[string]string{
					"env": {"prod": "C"},
				},
			},
		},
	}

	raw, err := json.Marshal(hb)
	if err != nil {
		t.Fatalf("marshal AgentHeartbeatRequest: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		t.Fatalf("unmarshal raw map: %v", err)
	}
	usMap, ok := rawMap["update_status"].(map[string]any)
	if !ok {
		t.Fatalf("missing update_status object in JSON: %s", string(raw))
	}
	for _, key := range []string{"phase", "target_version", "last_error_code", "failed_count"} {
		if _, exists := usMap[key]; !exists {
			t.Fatalf("update_status missing JSON key %q: %v", key, usMap)
		}
	}
	if _, ok := rawMap["action_descriptors"].([]any); !ok {
		t.Fatalf("missing action_descriptors array in JSON: %s", string(raw))
	}

	var decoded AgentHeartbeatRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal AgentHeartbeatRequest: %v", err)
	}
	if decoded.UpdateStatus == nil || decoded.UpdateStatus.Phase != "staging" || decoded.UpdateStatus.TargetVersion != "v0.12.0" || decoded.UpdateStatus.LastErrorCode != "E_NONE" || decoded.UpdateStatus.FailedCount != 2 {
		t.Fatalf("UpdateStatus round-trip mismatch: %+v", decoded.UpdateStatus)
	}
	if len(decoded.ActionDescriptors) != 1 || decoded.ActionDescriptors[0].ActionID != "repo:deploy-staging" || decoded.ActionDescriptors[0].ParamTierOverrides["env"]["prod"] != "C" {
		t.Fatalf("ActionDescriptors round-trip mismatch: %+v", decoded.ActionDescriptors)
	}

	// AgentSummary carries the same optional wire fields.
	summary := AgentSummary{
		ID:                "agt_0123456789ab",
		UpdateStatus:      decoded.UpdateStatus,
		ActionDescriptors: decoded.ActionDescriptors,
	}
	sRaw, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal AgentSummary: %v", err)
	}
	var sDec AgentSummary
	if err := json.Unmarshal(sRaw, &sDec); err != nil {
		t.Fatalf("unmarshal AgentSummary: %v", err)
	}
	if sDec.UpdateStatus == nil || sDec.UpdateStatus.TargetVersion != "v0.12.0" || len(sDec.ActionDescriptors) != 1 {
		t.Fatalf("AgentSummary round-trip mismatch: %+v", sDec)
	}

	// SanitizeUpdateStatusSummary bounds, strips ANSI, clamps negative count, and returns nil when empty.
	if got := SanitizeUpdateStatusSummary(nil); got != nil {
		t.Fatalf("expected nil for nil input, got %+v", got)
	}
	if got := SanitizeUpdateStatusSummary(&UpdateStatusSummary{Phase: "bad phase!", TargetVersion: "/etc/passwd", LastErrorCode: "bad code!", FailedCount: -3}); got != nil {
		t.Fatalf("expected nil when all fields are invalid, got %+v", got)
	}
	san := SanitizeUpdateStatusSummary(&UpdateStatusSummary{
		Phase:         "\x1b[33mDOWNLOADING\x1b[0m",
		TargetVersion: " v0.12.0 ",
		LastErrorCode: " E_CHECKSUM ",
		FailedCount:   -5,
	})
	if san == nil || san.Phase != "downloading" || san.TargetVersion != "v0.12.0" || san.LastErrorCode != "E_CHECKSUM" || san.FailedCount != 0 {
		t.Fatalf("unexpected sanitized UpdateStatusSummary: %+v", san)
	}
}

func TestValidateAndSanitizeActionDescriptors(t *testing.T) {
	valid := ActionDescriptor{
		ActionID:      "host:corp-deploy",
		Category:      "deploy",
		BaseTier:      "B",
		Source:        "host_extension",
		DefaultDryRun: true,
		ParamTierOverrides: map[string]map[string]string{
			"env": {"staging": "B", "prod": "C"},
		},
	}
	if err := ValidateActionDescriptor(valid); err != nil {
		t.Fatalf("valid ActionDescriptor rejected: %v", err)
	}

	// Reject script paths, invalid IDs, unknown category/source, invalid tier, destructive<C, downgrade override, secret key.
	invalidCases := []struct {
		name string
		desc ActionDescriptor
	}{
		{"path in action_id", ActionDescriptor{ActionID: "scripts/deploy.sh", BaseTier: "B"}},
		{"unknown prefix", ActionDescriptor{ActionID: "evil:deploy", BaseTier: "B"}},
		{"invalid category", ActionDescriptor{ActionID: "deploy-app", Category: "shell", BaseTier: "B"}},
		{"path in source", ActionDescriptor{ActionID: "deploy-app", Source: "/usr/local/bin/deploy", BaseTier: "B"}},
		{"invalid base tier", ActionDescriptor{ActionID: "deploy-app", BaseTier: "Z"}},
		{"destructive below C", ActionDescriptor{ActionID: "wipe-env", BaseTier: "B", Destructive: true}},
		{"downgrade override", ActionDescriptor{ActionID: "deploy-app", BaseTier: "B", ParamTierOverrides: map[string]map[string]string{"env": {"dev": "A"}}}},
		{"secret key in overrides", ActionDescriptor{ActionID: "deploy-app", BaseTier: "B", ParamTierOverrides: map[string]map[string]string{"api_key_env": {"x": "C"}}}},
		{"path traversal in override val", ActionDescriptor{ActionID: "deploy-app", BaseTier: "B", ParamTierOverrides: map[string]map[string]string{"env": {"../prod": "C"}}}},
		{"invalid override tier", ActionDescriptor{ActionID: "deploy-app", BaseTier: "B", ParamTierOverrides: map[string]map[string]string{"env": {"prod": "D"}}}},
	}
	for _, tc := range invalidCases {
		if err := ValidateActionDescriptor(tc.desc); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}

	// SanitizeActionDescriptors: nil on empty, strips invalid, deduplicates, hardens destructive->C, clamps downgrades.
	if got := SanitizeActionDescriptors(nil); got != nil {
		t.Fatalf("expected nil for nil slice, got %+v", got)
	}
	if got := SanitizeActionDescriptors([]ActionDescriptor{{ActionID: "../evil.sh", BaseTier: "A"}}); got != nil {
		t.Fatalf("expected nil when all entries invalid, got %+v", got)
	}

	sanitized := SanitizeActionDescriptors([]ActionDescriptor{
		{
			ActionID:      "REPO:Deploy-Staging",
			Category:      "DEPLOY",
			BaseTier:      "b",
			Source:        "repo_playbook",
			DefaultDryRun: true,
			ParamTierOverrides: map[string]map[string]string{
				"env":        {"dev": "A", "prod": "c", "../escape": "C"},
				"secret_env": {"TOKEN": "C"},
			},
		},
		{
			ActionID: "repo:deploy-staging", // duplicate after normalization
			BaseTier: "A",
		},
		{
			ActionID:    "nuke-preview",
			Category:    "invalid_cat",
			BaseTier:    "A",
			Source:      "/tmp/script.sh",
			Destructive: true,
		},
		{
			ActionID: "bad/path",
			BaseTier: "A",
		},
	})
	if len(sanitized) != 2 {
		t.Fatalf("expected 2 sanitized descriptors, got %d: %+v", len(sanitized), sanitized)
	}
	first := sanitized[0]
	if first.ActionID != "repo:deploy-staging" || first.Category != "deploy" || first.BaseTier != "B" || first.Source != "repo_playbook" {
		t.Fatalf("unexpected first sanitized descriptor: %+v", first)
	}
	if _, leaked := first.ParamTierOverrides["secret_env"]; leaked {
		t.Fatalf("secret_env key must be stripped from ParamTierOverrides: %+v", first.ParamTierOverrides)
	}
	if _, leaked := first.ParamTierOverrides["env"]["../escape"]; leaked {
		t.Fatalf("path traversal value must be stripped: %+v", first.ParamTierOverrides)
	}
	if got := first.ParamTierOverrides["env"]["dev"]; got != "B" {
		t.Fatalf("downgrade override must clamp monotonically to base tier B, got %q", got)
	}
	if got := first.ParamTierOverrides["env"]["prod"]; got != "C" {
		t.Fatalf("expected prod override C, got %q", got)
	}

	second := sanitized[1]
	if second.BaseTier != "C" || !second.Destructive || second.Category != "" || second.Source != "" {
		t.Fatalf("expected destructive descriptor fail-closed to C with scrubbed category/source: %+v", second)
	}

	// Enforce MaxActionDescriptorsPerAgent (64) cap.
	many := make([]ActionDescriptor, 0, MaxActionDescriptorsPerAgent+15)
	for i := 0; i < MaxActionDescriptorsPerAgent+15; i++ {
		many = append(many, ActionDescriptor{
			ActionID: fmt.Sprintf("host:act-%03d", i),
			Category: "ops",
			BaseTier: "B",
			Source:   "host_extension",
		})
	}
	capped := SanitizeActionDescriptors(many)
	if len(capped) != MaxActionDescriptorsPerAgent {
		t.Fatalf("expected cap %d, got %d", MaxActionDescriptorsPerAgent, len(capped))
	}

	// Enforce MaxActionParamOverrides and MaxActionParamOverrideValues bounds.
	hugeOverrides := make(map[string]map[string]string, MaxActionParamOverrides+5)
	for i := 0; i < MaxActionParamOverrides+5; i++ {
		vals := make(map[string]string, MaxActionParamOverrideValues+5)
		for j := 0; j < MaxActionParamOverrideValues+5; j++ {
			vals[fmt.Sprintf("v%02d", j)] = "C"
		}
		hugeOverrides[fmt.Sprintf("p%02d", i)] = vals
	}
	bounded, ok := SanitizeActionDescriptor(ActionDescriptor{
		ActionID:           "bounded-act",
		BaseTier:           "B",
		ParamTierOverrides: hugeOverrides,
	})
	if !ok {
		t.Fatal("expected bounded-act to sanitize")
	}
	if len(bounded.ParamTierOverrides) != MaxActionParamOverrides {
		t.Fatalf("expected %d param overrides, got %d", MaxActionParamOverrides, len(bounded.ParamTierOverrides))
	}
	for k, v := range bounded.ParamTierOverrides {
		if len(v) != MaxActionParamOverrideValues {
			t.Fatalf("override[%q] expected %d values, got %d", k, MaxActionParamOverrideValues, len(v))
		}
	}
}

func TestActionDescriptorEffectiveTier(t *testing.T) {
	desc := ActionDescriptor{
		ActionID: "host:corp-deploy",
		BaseTier: "B",
		ParamTierOverrides: map[string]map[string]string{
			"env":   {"dev": "A", "staging": "B", "prod": "C"},
			"force": {"true": "C"},
		},
	}
	if got := desc.EffectiveTier(nil); got != "B" {
		t.Fatalf("EffectiveTier(nil) = %q, want B", got)
	}
	if got := desc.EffectiveTier(map[string]any{"env": "dev"}); got != "B" {
		t.Fatalf("EffectiveTier(env=dev) must not downgrade below B, got %q", got)
	}
	if got := desc.EffectiveTier(map[string]any{"env": "prod"}); got != "C" {
		t.Fatalf("EffectiveTier(env=prod) = %q, want C", got)
	}
	if got := desc.EffectiveTier(map[string]any{"force": true}); got != "C" {
		t.Fatalf("EffectiveTier(force=true) = %q, want C", got)
	}
	destructive := ActionDescriptor{ActionID: "destroy-all", BaseTier: "A", Destructive: true}
	if got := destructive.EffectiveTier(map[string]any{"env": "dev"}); got != "C" {
		t.Fatalf("destructive EffectiveTier = %q, want C", got)
	}
	unknown := ActionDescriptor{ActionID: "unknown-tier", BaseTier: strings.Repeat("?", 3)}
	if got := unknown.EffectiveTier(nil); got != "C" {
		t.Fatalf("unknown BaseTier must fail closed to C, got %q", got)
	}
}
