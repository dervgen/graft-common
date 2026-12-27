package toolspec

import "testing"

func TestNewDeniedErrorCodesClassifiedAsSecurityDenials(t *testing.T) {
	codes := []ErrorCode{
		ErrCodeScopeDenied,
		ErrCodeToolchainInstallDenied,
		ErrCodeGitActionDenied,
		ErrCodePublishDenied,
		ErrCodeActionUntrusted,
		ErrCodeActionHashMismatch,
	}
	for _, c := range codes {
		if got := OutcomeForErrorCode(c); got != "denied" {
			t.Errorf("OutcomeForErrorCode(%s) = %q, want denied", c, got)
		}
		if got := SecurityDenialReason(c); got == "" {
			t.Errorf("SecurityDenialReason(%s) returned empty string", c)
		}
	}
}
