package nodelabels

import (
	"fmt"
	"strings"
	"testing"
)

func TestValidateKeyAndValue(t *testing.T) {
	validKeys := []string{
		"a",
		"team",
		"project_1",
		"node-role.graft.somlab.top/light-dev",
		"topology.graft.somlab.top/region",
		KeyOS,
		strings.Repeat("a", MaxNameLen),
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "/ok-name_1.2",
	}
	for _, k := range validKeys {
		if err := ValidateKey(k); err != nil {
			t.Errorf("ValidateKey(%q) unexpected error: %v", k, err)
		}
	}

	invalidKeys := []string{
		"",
		"tag:prod",
		"TAG:prod",
		"tag:staging/foo",
		"-bad",
		"bad-",
		"BadUpper",
		"prefix/BadUpper",
		"a/b/c",
		"/noname-prefix",
		"prefix/",
		"bad..prefix/name",
		"BAD.prefix/name",
		strings.Repeat("a", MaxNameLen+1),
		strings.Repeat("a", MaxPrefixLen+1) + "/ok",
		"has space",
	}
	for _, k := range invalidKeys {
		if err := ValidateKey(k); err == nil {
			t.Errorf("ValidateKey(%q) expected error, got nil", k)
		}
	}

	validValues := []string{"", "a", "true", "rtx-4090", "v1.2_3", strings.Repeat("z", MaxValueLen)}
	for _, v := range validValues {
		if err := ValidateValue(v); err != nil {
			t.Errorf("ValidateValue(%q) unexpected error: %v", v, err)
		}
	}

	invalidValues := []string{"-start", "end-", "Upper", "has space", "a/b", strings.Repeat("z", MaxValueLen+1)}
	for _, v := range invalidValues {
		if err := ValidateValue(v); err == nil {
			t.Errorf("ValidateValue(%q) expected error, got nil", v)
		}
	}
}

func TestSanitizeUserLabels(t *testing.T) {
	got, err := SanitizeUserLabels(map[string]string{
		RoleLightDev:     "true",
		"team":           "rendering",
		"empty-role-val": "",
	})
	if err != nil {
		t.Fatalf("SanitizeUserLabels unexpected error: %v", err)
	}
	if len(got) != 3 || got[RoleLightDev] != "true" || got["team"] != "rendering" || got["empty-role-val"] != "" {
		t.Fatalf("unexpected sanitized map: %#v", got)
	}

	// Reject system probe key override.
	if _, err := SanitizeUserLabels(map[string]string{KeyOS: "darwin"}); err == nil {
		t.Fatal("expected error when setting read-only system probe key")
	}

	// Reject forged security tag.
	if _, err := SanitizeUserLabels(map[string]string{"tag:prod": "true"}); err == nil {
		t.Fatal("expected error when setting tag:* key")
	}

	// Reject > MaxLabels.
	tooMany := make(map[string]string, MaxLabels+1)
	for i := 0; i <= MaxLabels; i++ {
		tooMany[fmt.Sprintf("k%d", i)] = "v"
	}
	if _, err := SanitizeUserLabels(tooMany); err == nil {
		t.Fatal("expected error when exceeding MaxLabels")
	}
}

func TestBuildHardwareLabels(t *testing.T) {
	m := BuildHardwareLabels("Linux", "amd64", "linux_bwrap", 16, 64, true, "NVIDIA", "NVIDIA GeForce RTX 4090")
	if m[KeyOS] != "linux" || m[KeyArch] != "amd64" || m[KeySandbox] != "linux_bwrap" {
		t.Fatalf("unexpected os/arch/sandbox: %#v", m)
	}
	if m[KeyCPUCores] != "16" || m[KeyMemoryGB] != "64" || m[KeyGPU] != "true" {
		t.Fatalf("unexpected cpu/mem/gpu: %#v", m)
	}
	if m[KeyGPUVendor] != "nvidia" || m[KeyGPUModel] != "nvidia-geforce-rtx-4090" {
		t.Fatalf("unexpected gpu vendor/model: %#v", m)
	}

	noGPU := BuildHardwareLabels("darwin", "arm64", "unsandboxed_trusted", 8, 16, false, "apple", "m4")
	if noGPU[KeyGPU] != "false" {
		t.Fatalf("expected gpu=false, got %#v", noGPU)
	}
	if _, ok := noGPU[KeyGPUVendor]; ok {
		t.Fatalf("expected no gpu-vendor when gpu=false: %#v", noGPU)
	}
}

func TestMergeEffectiveLabels(t *testing.T) {
	legacy := []string{
		"light-dev",
		"GPU",
		"hosted",
		"team=core",
		"custom-box",
		"tag:prod",
		"graft.somlab.top/os=windows", // system key in legacy must be ignored
		"bad value!",
	}
	user := map[string]string{
		"team":            "rendering", // overrides legacy team=core
		KeyOS:             "fake-os",   // system key in user must be ignored
		"tag:admin":       "true",      // security tag must be ignored
		KeyTopologyRegion: "ap-northeast-1",
	}
	sys := BuildHardwareLabels("linux", "amd64", "linux_bwrap", 8, 32, false, "", "")

	merged := MergeEffectiveLabels(legacy, user, sys)
	if merged[RoleLightDev] != "true" || merged[RoleGPU] != "true" {
		t.Fatalf("expected standard legacy roles mapped, got %#v", merged)
	}
	if merged[KeyTopologyEnv] != "hosted" {
		t.Fatalf("expected legacy hosted mapped to topology env, got %#v", merged)
	}
	if merged["team"] != "rendering" {
		t.Fatalf("expected user label to override legacy, got %q", merged["team"])
	}
	if merged[LegacyPrefix+"custom-box"] != "true" {
		t.Fatalf("expected custom legacy token preserved under legacy prefix, got %#v", merged)
	}
	if merged[KeyOS] != "linux" {
		t.Fatalf("expected system key to win, got %q", merged[KeyOS])
	}
	if merged[KeyTopologyRegion] != "ap-northeast-1" {
		t.Fatalf("expected user topology region preserved, got %q", merged[KeyTopologyRegion])
	}
	for k := range merged {
		if strings.HasPrefix(strings.ToLower(k), "tag:") {
			t.Fatalf("security tag leaked into merged labels: %q", k)
		}
	}
}

func TestParseSelectorAndMatch(t *testing.T) {
	labels := map[string]string{
		RoleGPU:          "true",
		KeyOS:            "linux",
		"team":           "rendering",
		"empty-val-flag": "",
	}

	cases := []struct {
		expr string
		want bool
	}{
		{"", true},
		{"   ", true},
		{RoleGPU + "=true", true},
		{RoleGPU + "=true, " + KeyOS + "=linux", true},
		{RoleGPU + "=true,team!=infra", true},
		{RoleGPU + ",!missing-key", true},
		{"empty-val-flag=", true},
		{"missing!=prod", true},
		{RoleGPU + "=false", false},
		{"team!=rendering", false},
		{"!team", false},
		{"missing-key", false},
	}
	for _, tc := range cases {
		sel, err := ParseSelector(tc.expr)
		if err != nil {
			t.Fatalf("ParseSelector(%q) unexpected error: %v", tc.expr, err)
		}
		if got := sel.Match(labels); got != tc.want {
			t.Errorf("ParseSelector(%q).Match() = %v, want %v", tc.expr, got, tc.want)
		}
	}

	invalidExprs := []string{
		"a=1,",
		",a=1",
		"a=1,,b=2",
		"tag:prod=true",
		"a==1",
		"!BadKey",
		"a=BadVal",
		strings.Repeat("k=v,", MaxSelectorTerms) + "k=v",
	}
	for _, expr := range invalidExprs {
		if _, err := ParseSelector(expr); err == nil {
			t.Errorf("ParseSelector(%q) expected error, got nil", expr)
		}
	}
}

func TestRFC0035PlatformSDKLabelKeys(t *testing.T) {
	sdkKeys := []string{
		KeySDKXcode,
		KeySDKAndroid,
		KeySDKFlutter,
		KeySDKMSBuild,
	}
	for _, k := range sdkKeys {
		if err := ValidateKey(k); err != nil {
			t.Errorf("ValidateKey(%q) unexpected error: %v", k, err)
		}
		if !IsSystemKey(k) {
			t.Errorf("IsSystemKey(%q) = false, want true", k)
		}
		if _, err := SanitizeUserLabels(map[string]string{k: "true"}); err == nil {
			t.Errorf("SanitizeUserLabels allowed forging read-only SDK key %q", k)
		}
	}

	eff := MergeEffectiveLabels(nil, map[string]string{
		"team":        "mobile",
		KeySDKMSBuild: "true", // forged user SDK label must be stripped when absent from sys
	}, map[string]string{
		KeyOS:         "darwin",
		KeySDKXcode:   "true",
		KeySDKFlutter: "true",
	})
	if _, forged := eff[KeySDKMSBuild]; forged {
		t.Errorf("MergeEffectiveLabels failed to strip unprobed user-forged SDK key %q: %#v", KeySDKMSBuild, eff)
	}
	sel, err := ParseSelector(KeyOS + "=darwin," + KeySDKXcode + "=true")
	if err != nil {
		t.Fatalf("ParseSelector: %v", err)
	}
	if !sel.Match(eff) {
		t.Errorf("expected selector to match effective labels %#v", eff)
	}
}
