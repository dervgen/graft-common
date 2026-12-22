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
		"figma=figd_1234567890abcdef",
		"meshy=msy_1234567890abcdef",
		"tripo=tsk_1234567890abcdef",
		`{"api-key":"my-super-secret-value"}`,
		`{"device_code":"dc_secret_value_123"}`,
		`{"x_api_key":"xapi_secret_value_123"}`,
		`{"database_url":"postgres://u:p@host/db"}`,
	}
	for _, s := range samples {
		out := r.RedactString(s)
		if strings.Contains(out, "abcdef1234567890") ||
			strings.Contains(out, "1234567890abcdef") ||
			strings.Contains(out, "my-super-secret-value") ||
			strings.Contains(out, "dc_secret_value_123") ||
			strings.Contains(out, "xapi_secret_value_123") ||
			strings.Contains(out, "postgres://u:p@host/db") {
			t.Errorf("RedactString(%q) leaked secret: %q", s, out)
		}
	}
}
