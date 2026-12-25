package configspec

import (
	"fmt"
	"strings"
	"testing"
)

func TestDiffBeforeRedactedWhenPatchClearsExistingSecret(t *testing.T) {
	base := map[string]any{
		"plugins": map[string]any{
			"github": map[string]any{
				"env": map[string]any{
					"MY_VAR": "ghp_1234567890abcdef123456",
				},
			},
		},
	}
	patch := map[string]any{
		"plugins": map[string]any{
			"github": map[string]any{
				"env": map[string]any{
					"MY_VAR": "clean-value",
				},
			},
		},
	}
	res := ClassifyConfigPatchWithOptions(base, patch, ClassifyOptions{SecretMode: SecretModeBlock})
	if !res.Valid {
		t.Fatalf("expected clearing patch to be valid, errors=%v", res.Errors)
	}
	if len(res.Diff) == 0 {
		t.Fatal("expected non-empty diff")
	}
	for _, d := range res.Diff {
		if strings.Contains(fmt.Sprint(d.Before), "ghp_1234567890abcdef123456") {
			t.Fatalf("expected base secret redacted in Diff.Before, got %#v", d.Before)
		}
	}
}
