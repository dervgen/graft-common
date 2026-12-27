package toolspec

import (
	"errors"
	"os"
	"testing"

	"github.com/dervgen/graft-common/workspace"
)

func TestClassifyOutcomeAndDenialReason(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want ErrorCode
	}{
		{"nil", nil, ErrCodeOK},
		{"ws not found", workspace.ErrNotFound, ErrCodeWSNotFound},
		{"workdir not found", workspace.ErrWorkdirNotFound, ErrCodeWorkdirNotFound},
		{"worktree not found", workspace.ErrWorktreeNotFound, ErrCodeWorkdirNotFound},
		{"worktree dirty", workspace.ErrWorktreeDirty, ErrCodeWorktreeDirty},
		{"workdir busy", workspace.ErrWorkdirBusy, ErrCodeWorkdirBusy},
		{"head immutable", workspace.ErrHeadImmutable, ErrCodeHeadImmutable},
		{"sandbox disk low", workspace.ErrSandboxDiskLow, ErrCodeSandboxDiskLow},
		{"storage backend unavailable", workspace.ErrStorageBackendUnavailable, ErrCodeStorageBackendUnavail},
		{"invalid id", workspace.ErrInvalidID, ErrCodeInvalidParams},
		{"sensitive", workspace.ErrSensitiveFile, ErrCodeSensitivePath},
		{"git dir", workspace.ErrGitDirProtected, ErrCodeGitInternal},
		{"path escape", workspace.ErrPathEscape, ErrCodePathJail},
		{"perm denied", workspace.ErrPermissionDenied, ErrCodeModeDenied},
		{"os not exist", os.ErrNotExist, ErrCodeNotFound},
		{"msg ws not found", errors.New("workspace not found"), ErrCodeWSNotFound},
		{"msg no such file", errors.New("open x: no such file"), ErrCodeNotFound},
		{"other", errors.New("boom"), ErrCodeInternal},
	}
	for _, tc := range cases {
		if got := ClassifyWorkspaceOrPathError(tc.err); got != tc.want {
			t.Errorf("Classify(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	if got := OutcomeForErrorCode(ErrCodeOK); got != "ok" {
		t.Errorf("Outcome(OK) = %q", got)
	}
	if got := OutcomeForErrorCode(ErrCodePathJail); got != "denied" {
		t.Errorf("Outcome(PathJail) = %q", got)
	}
	if got := OutcomeForErrorCode(ErrCodeHeadImmutable); got != "denied" {
		t.Errorf("Outcome(HeadImmutable) = %q", got)
	}
	if got := OutcomeForErrorCode(ErrCodeInternal); got != "tool_is_error" {
		t.Errorf("Outcome(Internal) = %q", got)
	}

	denials := map[ErrorCode]string{
		ErrCodePathJail:             "path_escape",
		ErrCodeGitInternal:          "git_internal",
		ErrCodeSensitivePath:        "sensitive_path",
		ErrCodeCmdAllowlist:         "cmd_allowlist",
		ErrCodeCategoryDenied:       "category_denied",
		ErrCodeModeDenied:           "mode_denied",
		ErrCodeScopeDenied:          "scope_denied",
		ErrCodeBaselineImmutable:    "baseline_immutable",
		ErrCodeHeadImmutable:        "head_immutable",
		ErrCodeSessionMismatch:      "session_mismatch",
		ErrCodeProtectedBranch:      "protected_branch",
		ErrCodeRemoteConfigDisabled: "remote_config_disabled",
		ErrCodeConfigImmutable:      "config_immutable",
		ErrCodeConfigProposalReq:    "config_proposal_required",
		ErrCodeSecretPolicyBlocked:  "secret_policy_blocked",
		ErrCodeNotFound:             "",
	}
	for code, want := range denials {
		if got := SecurityDenialReason(code); got != want {
			t.Errorf("SecurityDenialReason(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestCatalogBuilders(t *testing.T) {
	if got := len(CatalogWithCapabilityOptions(CapabilityPolicy{})); got != 29 {
		t.Fatalf("CatalogWithCapabilityOptions({}) len = %d, want 29", got)
	}
	if got := len(CatalogWithCapabilityOptions(CapabilityPolicy{AllowMCPGitHub: true})); got != 43 {
		t.Fatalf("CatalogWithCapabilityOptions(github) len = %d, want 43", got)
	}
	if got := len(CatalogWithCapabilityOptions(CapabilityPolicy{AllowMCPGitHub: true, AllowMCPInitEnv: true})); got != 45 {
		t.Fatalf("CatalogWithCapabilityOptions(github+initenv) len = %d, want 45", got)
	}
	if got := len(CatalogWithCapabilityOptions(CapabilityPolicy{AllowMCPGitHub: true, AllowMCPInitEnv: true, AllowMCPSSH: true, AllowMCPColab: true})); got != 51 {
		t.Fatalf("CatalogWithCapabilityOptions(4 caps) len = %d, want 51", got)
	}
	full := CatalogWithCapabilityOptions(CapabilityPolicy{
		AllowMCPFork: true, AllowMCPGitHub: true, AllowMCPInitEnv: true, AllowMCPSSH: true, AllowMCPColab: true, AllowMCPFleet: true,
	})
	if len(full) != 54 {
		t.Fatalf("full default catalog len = %d, want 54", len(full))
	}
	for _, leg := range []string{"run_command", "ssh_exec", "colab_exec"} {
		if _, ok := FindSpec(full, leg); ok {
			t.Fatalf("legacy alias %q must not exist in pre-release catalog", leg)
		}
	}
	if got := len(GitHubCatalog()); got != 14 {
		t.Fatalf("GitHubCatalog len = %d, want 14", got)
	}
	if got := len(FleetCatalog()); got != 3 {
		t.Fatalf("FleetCatalog len = %d, want 3", got)
	}
	if _, ok := FindSpec(DefaultCatalog(), "no_such_tool"); ok {
		t.Fatal("expected missing tool lookup to return false")
	}
}

func TestRFC0030ErrorCodesAndOutcomes(t *testing.T) {
	// TC-CMN-02: all 6 RFC-0030 ErrorCodes are unique, non-empty, and map deterministically.
	cases := []struct {
		code       ErrorCode
		wantValue  string
		wantOut    string
		wantDenial string
	}{
		{ErrCodeActionNotFound, "E_ACTION_NOT_FOUND", "tool_is_error", ""},
		{ErrCodeActionUntrusted, "E_ACTION_UNTRUSTED", "denied", "action_untrusted"},
		{ErrCodeActionHashMismatch, "E_ACTION_HASH_MISMATCH", "denied", "action_hash_mismatch"},
		{ErrCodeActionParamInvalid, "E_ACTION_PARAM_INVALID", "tool_is_error", ""},
		{ErrCodeCloudAuthRequired, "E_CLOUD_AUTH_REQUIRED", "tool_is_error", ""},
		{ErrCodeCloudLeaseExpired, "E_CLOUD_LEASE_EXPIRED", "tool_is_error", ""},
	}
	seen := make(map[ErrorCode]bool, len(cases))
	for _, tc := range cases {
		if tc.code == "" {
			t.Fatalf("empty ErrorCode for %s", tc.wantValue)
		}
		if string(tc.code) != tc.wantValue {
			t.Errorf("ErrorCode value = %q, want %q", tc.code, tc.wantValue)
		}
		if seen[tc.code] {
			t.Errorf("duplicate ErrorCode %q", tc.code)
		}
		seen[tc.code] = true
		if got := OutcomeForErrorCode(tc.code); got != tc.wantOut {
			t.Errorf("OutcomeForErrorCode(%q) = %q, want %q", tc.code, got, tc.wantOut)
		}
		if got := SecurityDenialReason(tc.code); got != tc.wantDenial {
			t.Errorf("SecurityDenialReason(%q) = %q, want %q", tc.code, got, tc.wantDenial)
		}
	}
}
