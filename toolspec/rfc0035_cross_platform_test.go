package toolspec

import (
	"slices"
	"testing"
)

func TestRFC0035CrossPlatformCatalogAndToolchains(t *testing.T) {
	full := CatalogWithCapabilityOptions(CapabilityPolicy{
		AllowMCPFork:    true,
		AllowMCPGitHub:  true,
		AllowMCPInitEnv: true,
		AllowMCPSSH:     true,
		AllowMCPColab:   true,
		AllowMCPFleet:   true,
	})
	if len(full) != 54 {
		t.Fatalf("full catalog len = %d, want 54 (no tool bloat)", len(full))
	}

	buildSpec, ok := FindSpec(full, "build_project")
	if !ok {
		t.Fatal("missing build_project")
	}
	buildProps := buildSpec.InputSchema["properties"].(map[string]any)
	buildTools := buildProps["tool"].(map[string]any)["enum"].([]string)
	for _, want := range []string{"xcodebuild", "msbuild", "flutter", "tauri", "gradle", "dotnet", "swift"} {
		if !slices.Contains(buildTools, want) {
			t.Errorf("build_project tool enum missing %q", want)
		}
	}
	for _, prop := range []string{"platform", "scheme", "destination"} {
		if _, exists := buildProps[prop]; !exists {
			t.Errorf("build_project missing RFC-0035 property %q", prop)
		}
	}

	testSpec, ok := FindSpec(full, "run_tests")
	if !ok {
		t.Fatal("missing run_tests")
	}
	testProps := testSpec.InputSchema["properties"].(map[string]any)
	testRunners := testProps["runner"].(map[string]any)["enum"].([]string)
	for _, want := range []string{"xcodebuild", "msbuild", "flutter", "gradle", "dotnet", "swift"} {
		if !slices.Contains(testRunners, want) {
			t.Errorf("run_tests runner enum missing %q", want)
		}
	}
	for _, prop := range []string{"platform", "scheme", "destination"} {
		if _, exists := testProps[prop]; !exists {
			t.Errorf("run_tests missing RFC-0035 property %q", prop)
		}
	}

	pubSpec, ok := FindSpec(full, "package_publish")
	if !ok {
		t.Fatal("missing package_publish")
	}
	pubProps := pubSpec.InputSchema["properties"].(map[string]any)
	ecosystems := pubProps["ecosystem"].(map[string]any)["enum"].([]string)
	for _, want := range []string{"appstore", "testflight", "macos_notarize", "google_play", "msstore", "winget", "homebrew"} {
		if !slices.Contains(ecosystems, want) {
			t.Errorf("package_publish ecosystem enum missing %q", want)
		}
	}
	for _, prop := range []string{"artifact_path", "platform", "track"} {
		if _, exists := pubProps[prop]; !exists {
			t.Errorf("package_publish missing RFC-0035 property %q", prop)
		}
	}

	for _, id := range []string{"flutter", "android-sdk", "apple-xcode-cli", "windows-app-sdk"} {
		if _, found := LookupToolchain(id); !found {
			t.Errorf("BuiltinToolchains missing RFC-0035 toolchain %q", id)
		}
	}
}
