package redact

import (
	"bytes"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"testing"

	solumredact "github.com/dervgen/solum/core/redact"
)

func TestGraftPatternRulesCoverageAndMutationSafety(t *testing.T) {
	rules := GraftPatternRules()
	if len(rules) != 6 {
		t.Fatalf("len(GraftPatternRules()) = %d, want 6", len(rules))
	}
	for i, rule := range rules {
		if rule.Pattern == nil {
			t.Fatalf("rule[%d] has nil Pattern", i)
		}
		if rule.Replacement == "" {
			t.Fatalf("rule[%d] has empty Replacement", i)
		}
	}

	// Mutating the returned slice must not corrupt subsequent calls.
	rules[0] = PatternRule{}
	fresh := GraftPatternRules()
	if fresh[0].Pattern == nil || fresh[0].Replacement == "" {
		t.Fatal("mutating returned slice corrupted GraftPatternRules()")
	}
}

func TestNewRedactorRedactsAllSixGraftPatternClasses(t *testing.T) {
	r := NewRedactor()
	bare := solumredact.NewRedactor()

	cases := []struct {
		name     string
		input    string
		want     string
		mustHide string
	}{
		{
			name:     "gcs_client_secret",
			input:    "client=gcs_abcdef1234567890",
			want:     "client=gcs_[REDACTED]",
			mustHide: "abcdef1234567890",
		},
		{
			name:     "gagt1_agent_token",
			input:    "agent=gagt1_abcdef1234567890",
			want:     "agent=[REDACTED]",
			mustHide: "gagt1_abcdef1234567890",
		},
		{
			name:     "gplg1_plugin_token",
			input:    "plugin=gplg1_abcdef-1234_5678",
			want:     "plugin=[REDACTED]",
			mustHide: "gplg1_abcdef-1234_5678",
		},
		{
			name:     "gkey1_api_key",
			input:    "key=gkey1_0123456789ABCDEF",
			want:     "key=[REDACTED]",
			mustHide: "gkey1_0123456789ABCDEF",
		},
		{
			name:     "grft1_signed_access_token",
			input:    "bearer=grft1.payload_1234.sig_567890ab",
			want:     "bearer=grft1.[REDACTED]",
			mustHide: "payload_1234",
		},
		{
			name:     "grftr1_refresh_token",
			input:    "refresh=grftr1_0123456789abcdef_xyz",
			want:     "refresh=grftr1_[REDACTED]",
			mustHide: "0123456789abcdef_xyz",
		},
		{
			name:     "code_oauth_auth_code",
			input:    "auth=code_0123456789abcdef",
			want:     "auth=[REDACTED]",
			mustHide: "code_0123456789abcdef",
		},
		{
			name:     "rdt_redirect_ticket",
			input:    "redirect=rdt_ABCDEF0123456789abcd",
			want:     "redirect=[REDACTED]",
			mustHide: "rdt_ABCDEF0123456789abcd",
		},
		{
			name:     "graft_oidc_sess_cookie",
			input:    "graft_oidc_sess=sess_secret_payload_123; Path=/; HttpOnly",
			want:     "graft_oidc_sess=[REDACTED]; Path=/; HttpOnly",
			mustHide: "sess_secret_payload_123",
		},
		{
			name:     "graft_oidc_tx_cookie",
			input:    "graft_oidc_tx=tx_secret_payload_456&next=/",
			want:     "graft_oidc_tx=[REDACTED]&next=/",
			mustHide: "tx_secret_payload_456",
		},
		{
			name:     "graft_oidc_sess_urlencoded_upper",
			input:    "GRAFT_OIDC_SESS%3Dencoded_secret_789&ok=1",
			want:     "GRAFT_OIDC_SESS%3D[REDACTED]&ok=1",
			mustHide: "encoded_secret_789",
		},
		{
			name:     "graft_oidc_tx_urlencoded_lower",
			input:    "graft_oidc_tx%3dencoded_tx_999",
			want:     "graft_oidc_tx%3d[REDACTED]",
			mustHide: "encoded_tx_999",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Verify generic solum/core/redact alone no longer handles Graft patterns.
			if bareOut := bare.RedactString(tc.input); !strings.Contains(bareOut, tc.mustHide) {
				t.Fatalf("expected bare solum redactor not to hide Graft pattern %q, got %q", tc.mustHide, bareOut)
			}

			got := r.RedactString(tc.input)
			if got != tc.want {
				t.Errorf("RedactString(%q) = %q, want %q", tc.input, got, tc.want)
			}
			if strings.Contains(got, tc.mustHide) {
				t.Errorf("RedactString(%q) leaked %q in %q", tc.input, tc.mustHide, got)
			}

			// Verify structured RedactAny also scrubs Graft patterns.
			gotMap, ok := r.RedactAny(map[string]any{"msg": tc.input}).(map[string]any)
			if !ok {
				t.Fatalf("RedactAny returned unexpected type")
			}
			if gotMap["msg"] != tc.want {
				t.Errorf("RedactAny(msg) = %q, want %q", gotMap["msg"], tc.want)
			}
		})
	}
}

func TestOmittingAnyGraftRuleCausesLeak(t *testing.T) {
	// NEG-382-02: leave-one-out verification ensuring all 6 rules are distinct and required.
	allRules := GraftPatternRules()
	canonical := []struct {
		name     string
		sample   string
		mustHide string
	}{
		{"rule_0_gcs", "gcs_abcdef1234567890", "abcdef1234567890"},
		{"rule_1_agent_plugin_key", "gagt1_abcdef1234567890", "abcdef1234567890"},
		{"rule_2_access_token", "grft1.payload_1234.sig_567890ab", "payload_1234"},
		{"rule_3_refresh_token", "grftr1_0123456789abcdef_xyz", "0123456789abcdef_xyz"},
		{"rule_4_auth_code_rdt", "rdt_0123456789abcdef", "0123456789abcdef"},
		{"rule_5_oidc_cookie", "graft_oidc_sess=opaque_sess_val_123", "opaque_sess_val_123"},
	}
	if len(canonical) != len(allRules) {
		t.Fatalf("canonical sample count %d != rule count %d", len(canonical), len(allRules))
	}

	for omit := range allRules {
		t.Run("omit_"+canonical[omit].name, func(t *testing.T) {
			partial := solumredact.NewRedactor()
			for i, rule := range allRules {
				if i == omit {
					continue
				}
				partial.RegisterPatterns(rule)
			}
			out := partial.RedactString(canonical[omit].sample)
			if !strings.Contains(out, canonical[omit].mustHide) {
				t.Fatalf("omitting rule[%d] (%s) did not leak sample; got %q", omit, canonical[omit].name, out)
			}
		})
	}
}

func TestNewRedactorExplicitSecretsAndExtraRules(t *testing.T) {
	pinned := "super_bootstrap_secret_987654"
	r := NewRedactor(pinned)

	// Explicit startup secrets must be redacted alongside Graft patterns and survive FIFO saturation.
	for i := 0; i < 600; i++ {
		r.RegisterSecret(fmt.Sprintf("ephemeral_secret_%04d_payload", i))
	}
	in := "boot=" + pinned + " tok=gagt1_abcdef1234567890"
	out := r.RedactString(in)
	if strings.Contains(out, pinned) || strings.Contains(out, "abcdef1234567890") {
		t.Fatalf("expected pinned secret and Graft token both redacted, got %q", out)
	}

	// RegisterGraftPatterns(nil) must be a safe no-op; non-nil must attach all 6 rules.
	RegisterGraftPatterns(nil)
	manual := solumredact.NewRedactor()
	RegisterGraftPatterns(manual)
	if got := manual.RedactString("grft1.aaaaaaaa.bbbbbbbb"); got != "grft1.[REDACTED]" {
		t.Fatalf("RegisterGraftPatterns did not apply rules: got %q", got)
	}

	// NewRedactorWithRules combines pinned secrets, Graft rules, and custom caller rules.
	custom := NewRedactorWithRules(
		[]string{"pinned_custom_secret_42"},
		PatternRule{Pattern: regexp.MustCompile(`\bxcustom_[A-Za-z0-9]{10,}\b`), Replacement: "xcustom_[REDACTED]"},
	)
	got := custom.RedactString("a=pinned_custom_secret_42 b=gcs_abcdef1234567890 c=xcustom_0123456789ab")
	want := "a=[REDACTED] b=gcs_[REDACTED] c=xcustom_[REDACTED]"
	if got != want {
		t.Fatalf("NewRedactorWithRules = %q, want %q", got, want)
	}
}

func TestNewRedactorBenignTextNotOverRedacted(t *testing.T) {
	r := NewRedactor()
	benign := []string{
		"hello world from graft-common",
		"workspace=ws_0123456789abcdef agent=agt_0123456789ab user=usr_0123456789abcdef",
		"commit=b05e6cd0123456789abcdef0123456789abcdef0",
		"path=/var/lib/graft/workspaces/repo-alpha/main.go",
		"tsk_create_workspace tsk_sync_status_ok",
		"gcs_short",
		"gagt1_short",
		"gplg1_short",
		"gkey1_short",
		"grft1.missing_third_part",
		"grftr1_too_short",
		"code_not_hex_zzzzzzzzzzzzzzzz",
		"rdt_short123",
		"graft_oidc_mode=pkce&issuer=https://auth.example.com",
		`{"status":"ok","agent_id":"agt_123456","count":7}`,
	}
	for _, s := range benign {
		if got := r.RedactString(s); got != s {
			t.Errorf("RedactString(%q) over-redacted benign input to %q", s, got)
		}
	}
}

func TestNewSlogHandlerAndIsSensitiveKey(t *testing.T) {
	if NewSlogHandler(nil, nil) != nil {
		t.Fatal("expected NewSlogHandler(nil, nil) to return nil")
	}
	if !IsSensitiveKey("access_token") || !IsSensitiveKey("clientSecret") {
		t.Fatal("expected sensitive keys to be detected")
	}
	if IsSensitiveKey("workspace_id") || IsSensitiveKey("agent_name") {
		t.Fatal("expected benign keys not to be flagged sensitive")
	}

	var buf bytes.Buffer
	h := NewSlogHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}), nil)
	logger := slog.New(h)
	logger.Info("sync gagt1_abcdef1234567890",
		slog.String("note", "cookie graft_oidc_sess=opaque_sess_val_999"),
		slog.String("refresh", "grftr1_0123456789abcdef_xyz"),
		slog.String("access_token", "plain_key_secret_val"),
		slog.String("workspace_id", "ws_alpha_01"),
	)
	out := buf.String()
	for _, secret := range []string{"abcdef1234567890", "opaque_sess_val_999", "0123456789abcdef_xyz", "plain_key_secret_val"} {
		if strings.Contains(out, secret) {
			t.Fatalf("slog output leaked %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, `"workspace_id":"ws_alpha_01"`) {
		t.Fatalf("slog output clobbered benign workspace_id: %s", out)
	}
}

func TestNewRedactorConcurrentRaceSafety(t *testing.T) {
	r := NewRedactor("startup_pinned_secret_0001")
	samples := []string{
		"gcs_abcdef1234567890",
		"gagt1_abcdef1234567890",
		"gplg1_abcdef1234567890",
		"gkey1_abcdef1234567890",
		"grft1.payload_1234.sig_567890ab",
		"grftr1_0123456789abcdef_xyz",
		"code_0123456789abcdef",
		"rdt_0123456789abcdef",
		"graft_oidc_sess=sess_race_payload_123",
		"graft_oidc_tx=tx_race_payload_456",
		"startup_pinned_secret_0001",
	}

	const workers = 8
	const iters = 64
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if i%16 == 0 {
					r.RegisterSecret(fmt.Sprintf("race_dyn_%d_%d_secret", workerID, i))
				}
				if i%32 == 0 {
					r.PinSecret(fmt.Sprintf("race_pin_%d_secret", workerID))
				}
				sample := samples[(workerID+i)%len(samples)]
				got := r.RedactString("leak=" + sample)
				if strings.Contains(got, sample) {
					t.Errorf("concurrent RedactString leaked %q in %q", sample, got)
					return
				}
				_ = r.RedactAny(map[string]any{"payload": sample, "ok": "benign"})
			}
		}()
	}
	wg.Wait()
}
