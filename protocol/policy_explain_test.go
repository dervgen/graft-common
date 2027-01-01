package protocol

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestPolicyExplanationJSONRoundTrip(t *testing.T) {
	orig := PolicyExplanation{
		Tool:               "ext_blender_render",
		AgentID:            "agt_01",
		Endpoint:           "/mcp/v1",
		Verdict:            PolicyVerdictDenied,
		Summary:            "blocked by capability bundle policy",
		ErrorCode:          string(ErrCodeScopeDenied),
		VisibleInToolsList: false,
		VisibilityReason:   "requires bundle_3d",
		RequiredScope:      "mcp:plugins:use",
		RequiredMode:       "exec",
		EffectiveRiskTier:  "B",
		ScopeTrace: []ScopeLayerVerdict{
			{
				Layer:           "plan_union",
				Allowed:         false,
				Reason:          "active bundles lack bundle_3d",
				ActiveBundles:   []string{"bundle_coding"},
				RequiredBundles: []string{"bundle_3d", "bundle_all"},
			},
		},
		ModeTrace: []ModeLayerVerdict{
			{Layer: "server", CapMode: "exec", Allowed: true},
		},
		PluginTrace: &PluginPolicyVerdict{
			PluginID:           "blender",
			Path:               "path_a",
			EndpointPolicyMode: "all",
			EndpointMaxTier:    "C",
			PlanPluginMode:     "allowlist",
			ActiveBundles:      []string{"bundle_coding"},
			RequiredBundles:    []string{"bundle_3d", "bundle_all"},
			Allowed:            false,
			Reason:             "plugin blender requires bundle_3d",
		},
		ApprovalTrace: &ApprovalVerdict{
			SandboxTier:       string(SandboxLinuxBwrap),
			EffectiveRiskTier: "B",
			Posture:           "ux_first",
			BaseMode:          "turbo",
			EffectiveMode:     "review",
			ActiveClampID:     "mgrt_clamp_1",
			ActiveClampMode:   "review",
			Decision:          PolicyVerdictRequireApproval,
		},
		RecommendedActions: []string{"Upgrade to 3D Studio (bundle_3d) at /console/app?tab=billing"},
	}

	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal PolicyExplanation: %v", err)
	}
	var got PolicyExplanation
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal PolicyExplanation: %v", err)
	}
	if got.Tool != orig.Tool || got.Verdict != orig.Verdict || got.PluginTrace == nil || got.ApprovalTrace == nil {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if !slices.Equal(got.PluginTrace.RequiredBundles, orig.PluginTrace.RequiredBundles) {
		t.Fatalf("PluginTrace.RequiredBundles = %v, want %v", got.PluginTrace.RequiredBundles, orig.PluginTrace.RequiredBundles)
	}
	if got.ApprovalTrace.ActiveClampMode != "review" {
		t.Fatalf("ApprovalTrace.ActiveClampMode = %q, want review", got.ApprovalTrace.ActiveClampMode)
	}
}

func TestWorkspaceBriefWorktreesRoundTrip(t *testing.T) {
	orig := WorkspaceBrief{
		ID:        "wd_demo01",
		Kind:      "workdir",
		Mode:      "exec",
		Worktrees: []string{"wt_srv01", "wt_cli02"},
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal WorkspaceBrief: %v", err)
	}
	var got WorkspaceBrief
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal WorkspaceBrief: %v", err)
	}
	if !slices.Equal(got.Worktrees, orig.Worktrees) {
		t.Fatalf("Worktrees = %v, want %v", got.Worktrees, orig.Worktrees)
	}
}
