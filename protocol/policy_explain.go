package protocol

// PolicyExplanation verdict constants.
const (
	PolicyVerdictAllowImmediate  = "allow_immediate"
	PolicyVerdictRequireApproval = "require_approval"
	PolicyVerdictRequireStepUp   = "require_step_up"
	PolicyVerdictDenied          = "denied"
)

// PolicyExplanation describes the deterministic, side-effect-free evaluation of
// why a specific MCP tool (and optional action/args) is visible, allowed,
// approval-gated, step-up gated, or denied for the current caller and target agent.
// Kept as a dedicated nested wire DTO (never flattened onto AgentSummary).
type PolicyExplanation struct {
	PluginTrace        *PluginPolicyVerdict `json:"plugin_trace,omitempty"`
	ApprovalTrace      *ApprovalVerdict     `json:"approval_trace,omitempty"`
	Tool               string               `json:"tool"`
	Action             string               `json:"action,omitempty"`
	AgentID            string               `json:"agent_id,omitempty"`
	Endpoint           string               `json:"endpoint,omitempty"`
	Verdict            string               `json:"verdict"`
	Summary            string               `json:"summary,omitempty"`
	ErrorCode          string               `json:"error_code,omitempty"`
	VisibilityReason   string               `json:"visibility_reason,omitempty"`
	RequiredScope      string               `json:"required_scope,omitempty"`
	RequiredMode       string               `json:"required_mode,omitempty"`
	EffectiveRiskTier  string               `json:"effective_risk_tier,omitempty"`
	ScopeTrace         []ScopeLayerVerdict  `json:"scope_trace,omitempty"`
	ModeTrace          []ModeLayerVerdict   `json:"mode_trace,omitempty"`
	RecommendedActions []string             `json:"recommended_actions,omitempty"`
	VisibleInToolsList bool                 `json:"visible_in_tools_list"`
}

// ScopeLayerVerdict records the evaluation result at one of the 6 RFC-0034
// monotonic intersection layers (server, endpoint, plan_union, user_override,
// token, agent_cloud, agent_local).
type ScopeLayerVerdict struct {
	Layer           string   `json:"layer"`
	Reason          string   `json:"reason,omitempty"`
	ActiveBundles   []string `json:"active_bundles,omitempty"`
	RequiredBundles []string `json:"required_bundles,omitempty"`
	Allowed         bool     `json:"allowed"`
	AdminDenied     bool     `json:"admin_denied,omitempty"`
}

// ModeLayerVerdict records the permission-mode cap at one of the 5 monotonic
// mode layers (server, endpoint, token, org_policy, agent).
type ModeLayerVerdict struct {
	Layer   string `json:"layer"`
	CapMode string `json:"cap_mode"`
	Reason  string `json:"reason,omitempty"`
	Allowed bool   `json:"allowed"`
}

// PluginPolicyVerdict explains plugin-specific endpoint and plan capability
// bundle gates for Path A (ext_*), plugin_manage, and Path B federated tools.
type PluginPolicyVerdict struct {
	PluginID           string   `json:"plugin_id,omitempty"`
	Path               string   `json:"path,omitempty"`
	EndpointPolicyMode string   `json:"endpoint_policy_mode,omitempty"`
	EndpointMaxTier    string   `json:"endpoint_max_tier,omitempty"`
	PlanPluginMode     string   `json:"plan_plugin_mode,omitempty"`
	Reason             string   `json:"reason,omitempty"`
	ActiveBundles      []string `json:"active_bundles,omitempty"`
	RequiredBundles    []string `json:"required_bundles,omitempty"`
	Allowed            bool     `json:"allowed"`
}

// ApprovalVerdict explains the final execution approval posture combining
// sandbox tier, effective risk tier, user posture, active relax/tighten mode
// grants, and organization Step-Up policies.
type ApprovalVerdict struct {
	SandboxTier       string `json:"sandbox_tier,omitempty"`
	EffectiveRiskTier string `json:"effective_risk_tier,omitempty"`
	Posture           string `json:"posture,omitempty"`
	BaseMode          string `json:"base_mode,omitempty"`
	EffectiveMode     string `json:"effective_mode,omitempty"`
	ActiveGrantID     string `json:"active_grant_id,omitempty"`
	ActiveGrantEffect string `json:"active_grant_effect,omitempty"`
	ActiveClampID     string `json:"active_clamp_id,omitempty"`
	ActiveClampMode   string `json:"active_clamp_mode,omitempty"`
	Decision          string `json:"decision"`
	Reason            string `json:"reason,omitempty"`
	StepUpRequired    bool   `json:"step_up_required,omitempty"`
	OrgPolicyMatched  bool   `json:"org_policy_matched,omitempty"`
}
