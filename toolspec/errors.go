package toolspec

import (
	"errors"
	"os"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

// ErrorCode classifies tool invocation outcomes for observability and LLM self-improvement analytics.
type ErrorCode string

// Canonical tool invocation ErrorCode values.
const (
	ErrCodeOK                     ErrorCode = "E_OK"
	ErrCodeUnknownTool            ErrorCode = "E_UNKNOWN_TOOL"
	ErrCodeInvalidParams          ErrorCode = "E_INVALID_PARAMS"
	ErrCodeWSNotFound             ErrorCode = "E_WS_NOT_FOUND"
	ErrCodeMirrorNotFound         ErrorCode = "E_MIRROR_NOT_FOUND"
	ErrCodeModeDenied             ErrorCode = "E_MODE_DENIED"
	ErrCodeScopeDenied            ErrorCode = "E_SCOPE_DENIED"
	ErrCodePathJail               ErrorCode = "E_PATH_JAIL"
	ErrCodeGitInternal            ErrorCode = "E_GIT_INTERNAL"
	ErrCodeSensitivePath          ErrorCode = "E_SENSITIVE_PATH"
	ErrCodeNotFound               ErrorCode = "E_NOT_FOUND"
	ErrCodeEditNoMatch            ErrorCode = "E_EDIT_NO_MATCH"
	ErrCodeEditAmbiguous          ErrorCode = "E_EDIT_AMBIGUOUS"
	ErrCodeCmdAllowlist           ErrorCode = "E_CMD_ALLOWLIST"
	ErrCodeCategoryDenied         ErrorCode = "E_CATEGORY_DENIED"
	ErrCodeRecipeNotFound         ErrorCode = "E_RECIPE_NOT_FOUND"
	ErrCodeCustomCmdNotFound      ErrorCode = "E_CUSTOM_CMD_NOT_FOUND"
	ErrCodeExecSlotsFull          ErrorCode = "E_EXEC_SLOTS_FULL"
	ErrCodeBusyTask               ErrorCode = "E_BUSY_TASK"
	ErrCodeCmdTimeout             ErrorCode = "E_CMD_TIMEOUT"
	ErrCodeCmdNonZeroExit         ErrorCode = "E_CMD_NONZERO_EXIT"
	ErrCodeSandboxUnavailable     ErrorCode = "E_SANDBOX_UNAVAILABLE"
	ErrCodeBaselineImmutable      ErrorCode = "E_BASELINE_IMMUTABLE"
	ErrCodeSessionMismatch        ErrorCode = "E_SESSION_MISMATCH"
	ErrCodeQuotaExceeded          ErrorCode = "E_QUOTA_EXCEEDED"
	ErrCodeGitHubUnavailable      ErrorCode = "E_GITHUB_UNAVAILABLE"
	ErrCodeInitEnvUnavailable     ErrorCode = "E_INITENV_UNAVAILABLE"
	ErrCodeRemoteUnavailable      ErrorCode = "E_REMOTE_UNAVAILABLE"
	ErrCodeProtectedBranch        ErrorCode = "E_PROTECTED_BRANCH"
	ErrCodeConfirmRequired        ErrorCode = "E_CONFIRM_REQUIRED"
	ErrCodeGitHubAPI              ErrorCode = "E_GITHUB_API"
	ErrCodeRebaseConflict         ErrorCode = "E_REBASE_CONFLICT"
	ErrCodeRebaseInProgress       ErrorCode = "E_REBASE_IN_PROGRESS"
	ErrCodeConflictUnresolved     ErrorCode = "E_CONFLICT_UNRESOLVED"
	ErrCodeFleetNotFound          ErrorCode = "E_FLEET_NOT_FOUND"
	ErrCodeReviewNotFound         ErrorCode = "E_REVIEW_NOT_FOUND"
	ErrCodePreflightFailed        ErrorCode = "E_PREFLIGHT_FAILED"
	ErrCodeRemoteConfigDisabled   ErrorCode = "E_REMOTE_CONFIG_DISABLED"
	ErrCodeConfigImmutable        ErrorCode = "E_CONFIG_IMMUTABLE"
	ErrCodeConfigRevConflict      ErrorCode = "E_CONFIG_REVISION_CONFLICT"
	ErrCodeConfigValidation       ErrorCode = "E_CONFIG_VALIDATION"
	ErrCodeConfigProposalReq      ErrorCode = "E_CONFIG_PROPOSAL_REQUIRED"
	ErrCodeConfigProposalExp      ErrorCode = "E_CONFIG_PROPOSAL_EXPIRED"
	ErrCodeConfigRestartReq       ErrorCode = "E_CONFIG_RESTART_REQUIRED"
	ErrCodeSecretTicketExpired    ErrorCode = "E_SECRET_TICKET_EXPIRED"
	ErrCodeSecretPolicyBlocked    ErrorCode = "E_SECRET_POLICY_BLOCKED"
	ErrCodeGitLabBridgeUnavail    ErrorCode = "E_GITLAB_BRIDGE_UNAVAILABLE"
	ErrCodeWorkdirNotFound        ErrorCode = "E_WORKDIR_NOT_FOUND"
	ErrCodeWorktreeDirty          ErrorCode = "E_WORKTREE_DIRTY"
	ErrCodeWorkdirBusy            ErrorCode = "E_WORKDIR_BUSY"
	ErrCodeHeadImmutable          ErrorCode = "E_HEAD_IMMUTABLE"
	ErrCodeSandboxDiskLow         ErrorCode = "E_SANDBOX_DISK_LOW"
	ErrCodeStorageBackendUnavail  ErrorCode = "E_STORAGE_BACKEND_UNAVAILABLE"
	ErrCodeToolchainUnknown       ErrorCode = "E_TOOLCHAIN_UNKNOWN"
	ErrCodeToolchainInstallDenied ErrorCode = "E_TOOLCHAIN_INSTALL_DENIED"
	ErrCodeGitActionDenied        ErrorCode = "E_GIT_ACTION_DENIED"
	ErrCodeMirrorUnreachable      ErrorCode = "E_MIRROR_UNREACHABLE"
	ErrCodePublishDenied          ErrorCode = "E_PUBLISH_DENIED"
	ErrCodeActionNotFound         ErrorCode = "E_ACTION_NOT_FOUND"
	ErrCodeActionUntrusted        ErrorCode = "E_ACTION_UNTRUSTED"
	ErrCodeActionHashMismatch     ErrorCode = "E_ACTION_HASH_MISMATCH"
	ErrCodeActionParamInvalid     ErrorCode = "E_ACTION_PARAM_INVALID"
	ErrCodeCloudAuthRequired      ErrorCode = "E_CLOUD_AUTH_REQUIRED"
	ErrCodeCloudLeaseExpired      ErrorCode = "E_CLOUD_LEASE_EXPIRED"
	ErrCodeInternalPanic          ErrorCode = "E_INTERNAL_PANIC"
	ErrCodeInternal               ErrorCode = "E_INTERNAL"
)

// WorkspaceSnapshot carries non-sensitive workspace context captured during tool execution.
type WorkspaceSnapshot struct {
	ID            string
	Repo          string
	Branch        string
	BaseSHA       string
	Mode          string
	EffectiveMode string
}

// CallTelemetry stores structured execution signals without altering the MCP JSON-RPC wire payload.
type CallTelemetry struct {
	Workspace          WorkspaceSnapshot
	ErrorCode          ErrorCode
	Outcome            string
	Action             string
	Engine             string
	TaskID             string
	TaskStatus         string
	VerifiedTreeHash   string
	DirGuidancePaths   []string
	PartialPaths       []string
	ExecutedArgv       []string
	SearchHitPaths     []string
	CompletedPaths     []string
	AccessedPaths      []string
	DeliveredRulePaths []string
	ExitCode           int
	QueueWaitMS        int64
	TotalLines         int
	TotalBytes         int64
	Paginated          bool
	UntrustedWorkspace bool
	Detached           bool
	HasMore            bool
	Truncated          bool
}

// ClassifyWorkspaceOrPathError maps workspace and filesystem errors to structured ErrorCode values.
func ClassifyWorkspaceOrPathError(err error) ErrorCode {
	switch {
	case err == nil:
		return ErrCodeOK
	case errors.Is(err, workspace.ErrNotFound):
		return ErrCodeWSNotFound
	case errors.Is(err, workspace.ErrWorkdirNotFound), errors.Is(err, workspace.ErrWorktreeNotFound):
		return ErrCodeWorkdirNotFound
	case errors.Is(err, workspace.ErrWorktreeDirty):
		return ErrCodeWorktreeDirty
	case errors.Is(err, workspace.ErrWorkdirBusy):
		return ErrCodeWorkdirBusy
	case errors.Is(err, workspace.ErrHeadImmutable):
		return ErrCodeHeadImmutable
	case errors.Is(err, workspace.ErrSandboxDiskLow):
		return ErrCodeSandboxDiskLow
	case errors.Is(err, workspace.ErrStorageBackendUnavailable):
		return ErrCodeStorageBackendUnavail
	case errors.Is(err, workspace.ErrInvalidID):
		return ErrCodeInvalidParams
	case errors.Is(err, workspace.ErrSensitiveFile):
		return ErrCodeSensitivePath
	case errors.Is(err, workspace.ErrGitDirProtected):
		return ErrCodeGitInternal
	case errors.Is(err, workspace.ErrPathEscape):
		return ErrCodePathJail
	case errors.Is(err, workspace.ErrPermissionDenied):
		return ErrCodeModeDenied
	case errors.Is(err, os.ErrNotExist):
		return ErrCodeNotFound
	default:
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "not found") && strings.Contains(msg, "workspace"):
			return ErrCodeWSNotFound
		case strings.Contains(msg, "no such file"):
			return ErrCodeNotFound
		default:
			return ErrCodeInternal
		}
	}
}

// OutcomeForErrorCode maps an ErrorCode to a low-cardinality telemetry outcome label.
func OutcomeForErrorCode(code ErrorCode) string {
	switch code {
	case "", ErrCodeOK:
		return "ok"
	case ErrCodeModeDenied, ErrCodeScopeDenied, ErrCodePathJail, ErrCodeGitInternal, ErrCodeSensitivePath, ErrCodeCmdAllowlist, ErrCodeCategoryDenied, ErrCodeBaselineImmutable, ErrCodeHeadImmutable, ErrCodeSessionMismatch, ErrCodeProtectedBranch,
		ErrCodeRemoteConfigDisabled, ErrCodeConfigImmutable, ErrCodeConfigProposalReq, ErrCodeSecretPolicyBlocked,
		ErrCodeToolchainInstallDenied, ErrCodeGitActionDenied, ErrCodePublishDenied,
		ErrCodeActionUntrusted, ErrCodeActionHashMismatch:
		return "denied"
	default:
		return "tool_is_error"
	}
}

// SecurityDenialReason returns the low-cardinality metric reason label when code represents a security denial.
func SecurityDenialReason(code ErrorCode) string {
	switch code {
	case ErrCodePathJail:
		return "path_escape"
	case ErrCodeGitInternal:
		return "git_internal"
	case ErrCodeSensitivePath:
		return "sensitive_path"
	case ErrCodeCmdAllowlist:
		return "cmd_allowlist"
	case ErrCodeCategoryDenied:
		return "category_denied"
	case ErrCodeModeDenied:
		return "mode_denied"
	case ErrCodeScopeDenied:
		return "scope_denied"
	case ErrCodeBaselineImmutable:
		return "baseline_immutable"
	case ErrCodeHeadImmutable:
		return "head_immutable"
	case ErrCodeSessionMismatch:
		return "session_mismatch"
	case ErrCodeProtectedBranch:
		return "protected_branch"
	case ErrCodeRemoteConfigDisabled:
		return "remote_config_disabled"
	case ErrCodeConfigImmutable:
		return "config_immutable"
	case ErrCodeConfigProposalReq:
		return "config_proposal_required"
	case ErrCodeSecretPolicyBlocked:
		return "secret_policy_blocked"
	case ErrCodeToolchainInstallDenied:
		return "toolchain_install_denied"
	case ErrCodeGitActionDenied:
		return "git_action_denied"
	case ErrCodePublishDenied:
		return "publish_denied"
	case ErrCodeActionUntrusted:
		return "action_untrusted"
	case ErrCodeActionHashMismatch:
		return "action_hash_mismatch"
	default:
		return ""
	}
}
