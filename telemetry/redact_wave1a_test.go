package telemetry

import (
	"strings"
	"testing"
)

func TestRedactorGraftTokensAndHyphenatedKeys(t *testing.T) {
	r := NewRedactor()
	samples := []string{
		"tok=gagt1_abcdef1234567890",
		"plg=gplg1_abcdef1234567890",
		"key=gkey1_abcdef1234567890",
		`{"api-key":"my-super-secret-value"}`,
	}
	for _, s := range samples {
		out := r.RedactString(s)
		if strings.Contains(out, "abcdef1234567890") || strings.Contains(out, "my-super-secret-value") {
			t.Errorf("RedactString(%q) leaked secret: %q", s, out)
		}
	}
}
