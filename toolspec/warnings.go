package toolspec

// Canonical non-blocking policy warning codes emitted when UX-first posture allows
// sensitive operations with immediate user-visible risk notices.
const (
	WarnPlaintextSecretTransmitted = "W_PLAINTEXT_SECRET_TRANSMITTED" //nolint:gosec // G101: warning code identifier, not a credential
	WarnTier2AutoApplied           = "W_TIER2_AUTO_APPLIED"
	WarnConfirmSkipped             = "W_CONFIRM_SKIPPED"
	WarnUnsandboxedExec            = "W_UNSANDBOXED_EXEC"
	WarnCloudPolicyWeakened        = "W_CLOUD_POLICY_WEAKENED"
	WarnSensitivePathAccessed      = "W_SENSITIVE_PATH_ACCESSED"
	WarnProtectedBranchOp          = "W_PROTECTED_BRANCH_OP"
	WarnResourceLimitDegraded      = "W_RESOURCE_LIMIT_DEGRADED"
)
