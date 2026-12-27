package toolspec

import (
	"fmt"
	"slices"
	"strings"
)

// ToolchainLayer identifies whether a curated toolchain installs in isolated user-space
// (zero root, Tier B) or requires an opt-in OS system package manager (Tier C).
type ToolchainLayer string

// Canonical ToolchainLayer values.
const (
	ToolchainLayerUserSpace ToolchainLayer = "user_space"
	ToolchainLayerSystemPkg ToolchainLayer = "system_pkg"
)

// ToolchainSpec defines one curated, allowlisted local development software bundle (RFC-0027).
// Arbitrary package names, custom PPAs/repositories, and shell pipelines are intentionally excluded.
type ToolchainSpec struct {
	Packages      map[string][]string `json:"packages,omitempty"`
	ID            string              `json:"id"`
	DisplayName   string              `json:"display_name"`
	Description   string              `json:"description"`
	Layer         ToolchainLayer      `json:"layer"`
	RiskTier      string              `json:"risk_tier"`
	Categories    []CommandCategory   `json:"categories"`
	ProbeBinaries []string            `json:"probe_binaries"`
	MinDiskMB     int                 `json:"min_disk_mb"`
}

// ToolchainPlanItem represents one resolved step in a dry-run or execution plan.
type ToolchainPlanItem struct {
	ID                 string         `json:"id"`
	Layer              ToolchainLayer `json:"layer"`
	RiskTier           string         `json:"risk_tier"`
	Version            string         `json:"version,omitempty"`
	PackageManager     string         `json:"package_manager,omitempty"`
	Packages           []string       `json:"packages,omitempty"`
	ProbeBinaries      []string       `json:"probe_binaries"`
	MinDiskMB          int            `json:"min_disk_mb"`
	RequiresOOBApprove bool           `json:"requires_oob_approve"`
}

// ToolchainInstallPlan is the structured output of PlanToolchainInstall.
type ToolchainInstallPlan struct {
	HighestRiskTier    string              `json:"highest_risk_tier"`
	Items              []ToolchainPlanItem `json:"items"`
	TotalMinDiskMB     int                 `json:"total_min_disk_mb"`
	RequiresOOBApprove bool                `json:"requires_oob_approve"`
}

// BuiltinToolchains returns the curated declarative registry of supported local dev software.
func BuiltinToolchains() []ToolchainSpec {
	return []ToolchainSpec{
		{
			ID:            "rust",
			DisplayName:   "Rust Toolchain (rustup / cargo / clippy / rustfmt)",
			Description:   "Isolated user-space Rust compiler, Cargo, Clippy, and rustfmt under DataDir/toolchains.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest, CategoryQuality, CategoryDeps},
			ProbeBinaries: []string{"rustc", "cargo", "rustfmt"},
			MinDiskMB:     1500,
		},
		{
			ID:            "python-uv",
			DisplayName:   "Python & uv Toolchain",
			Description:   "Isolated user-space uv package/Python manager with pytest, ruff, and mypy.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest, CategoryQuality, CategoryDeps},
			ProbeBinaries: []string{"uv", "python3", "pytest", "ruff"},
			MinDiskMB:     500,
		},
		{
			ID:            "node-ts",
			DisplayName:   "Node.js / npm / pnpm Toolchain",
			Description:   "Isolated user-space Node.js LTS runtime with npm, pnpm, and TypeScript tooling.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest, CategoryQuality, CategoryDeps},
			ProbeBinaries: []string{"node", "npm", "pnpm"},
			MinDiskMB:     400,
		},
		{
			ID:            "go",
			DisplayName:   "Go Toolchain",
			Description:   "Official verified Go tarball plus gofmt, golangci-lint, staticcheck, and govulncheck.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest, CategoryQuality, CategoryDeps},
			ProbeBinaries: []string{"go", "gofmt", "golangci-lint"},
			MinDiskMB:     800,
		},
		{
			ID:            "bazelisk",
			DisplayName:   "Bazelisk / Bazel Launcher",
			Description:   "Verified Bazelisk binary for version-pinned Bazel builds.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest},
			ProbeBinaries: []string{"bazelisk", "bazel"},
			MinDiskMB:     200,
		},
		{
			ID:            "just",
			DisplayName:   "just Task Runner",
			Description:   "Declarative project recipe runner binary.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest},
			ProbeBinaries: []string{"just"},
			MinDiskMB:     50,
		},
		{
			ID:            "gh",
			DisplayName:   "GitHub CLI (gh)",
			Description:   "Verified official GitHub CLI release binary for local developer parity (MCP uses Host API Bridge).",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryWorkflow},
			ProbeBinaries: []string{"gh"},
			MinDiskMB:     80,
		},
		{
			ID:            "codegen-tools",
			DisplayName:   "Schema & Codegen CLI Bundle (buf / protoc / sqlc)",
			Description:   "User-space Protobuf and SQL code generation binaries.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryQuality},
			ProbeBinaries: []string{"buf", "protoc", "sqlc"},
			MinDiskMB:     300,
		},
		{
			ID:            "sec-tools",
			DisplayName:   "Security & CI Lint Bundle (gitleaks / actionlint / shellcheck)",
			Description:   "Offline secret scanning and workflow/script static analyzers.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryQuality},
			ProbeBinaries: []string{"gitleaks", "actionlint", "shellcheck"},
			MinDiskMB:     200,
		},
		{
			ID:            "cpp-gcc",
			DisplayName:   "GCC / G++ C/C++ Compiler Suite",
			Description:   "System C/C++ GNU compiler toolchain and debugger.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest},
			ProbeBinaries: []string{"gcc", "g++", "gdb"},
			Packages: map[string][]string{
				"apt":    {"gcc", "g++", "build-essential", "gdb"},
				"dnf":    {"gcc", "gcc-c++", "make", "gdb"},
				"brew":   {"gcc"},
				"winget": {"MSYS2.MSYS2"},
			},
			MinDiskMB: 1200,
		},
		{
			ID:            "cpp-clang-llvm",
			DisplayName:   "Clang / LLVM Toolchain",
			Description:   "System Clang compiler, LLVM tools, lld linker, lldb debugger, clang-format, and clang-tidy.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryQuality, CategoryDiag},
			ProbeBinaries: []string{"clang", "clang++", "clang-format", "clang-tidy", "lld"},
			Packages: map[string][]string{
				"apt":    {"clang", "clang-format", "clang-tidy", "lld", "lldb", "llvm"},
				"dnf":    {"clang", "clang-tools-extra", "lld", "lldb", "llvm"},
				"brew":   {"llvm"},
				"winget": {"LLVM.LLVM"},
			},
			MinDiskMB: 2000,
		},
		{
			ID:            "cpp-build-tools",
			DisplayName:   "C/C++ Build Orchestrators (CMake / Ninja / Meson / ccache)",
			Description:   "Native build generators, pkg-config, and compiler cache.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest},
			ProbeBinaries: []string{"cmake", "ninja", "meson", "pkg-config", "ccache"},
			Packages: map[string][]string{
				"apt":    {"cmake", "ninja-build", "meson", "pkg-config", "ccache"},
				"dnf":    {"cmake", "ninja-build", "meson", "pkgconf-pkg-config", "ccache"},
				"brew":   {"cmake", "ninja", "meson", "pkg-config", "ccache"},
				"winget": {"Kitware.CMake", "Ninja-build.Ninja"},
			},
			MinDiskMB: 500,
		},
		{
			ID:            "git-core",
			DisplayName:   "Git & Git LFS",
			Description:   "Core Git version control and Large File Storage extension.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryVCS},
			ProbeBinaries: []string{"git", "git-lfs"},
			Packages: map[string][]string{
				"apt":    {"git", "git-lfs"},
				"dnf":    {"git", "git-lfs"},
				"brew":   {"git", "git-lfs"},
				"winget": {"Git.Git", "GitHub.GitLFS"},
			},
			MinDiskMB: 200,
		},
		{
			ID:            "sandbox-linux",
			DisplayName:   "Linux Bubblewrap Sandbox",
			Description:   "Unprivileged Linux namespace sandbox runtime required by graft-agent exec mode.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryDiag},
			ProbeBinaries: []string{"bwrap"},
			Packages: map[string][]string{
				"apt": {"bubblewrap", "uidmap"},
				"dnf": {"bubblewrap", "shadow-utils"},
			},
			MinDiskMB: 50,
		},
		{
			ID:            "java-jdk",
			DisplayName:   "OpenJDK 21 / Maven / Gradle",
			Description:   "JVM development kit and build tools.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest, CategoryDeps},
			ProbeBinaries: []string{"java", "javac", "mvn", "gradle"},
			Packages: map[string][]string{
				"apt":    {"openjdk-21-jdk", "maven", "gradle"},
				"dnf":    {"java-21-openjdk-devel", "maven", "gradle"},
				"brew":   {"openjdk@21", "maven", "gradle"},
				"winget": {"EclipseAdoptium.Temurin.21.JDK"},
			},
			MinDiskMB: 1200,
		},
		{
			ID:            "sys-diag",
			DisplayName:   "System Binary & Performance Diagnostics",
			Description:   "Read-only binary inspection and profiling tools.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryDiag},
			ProbeBinaries: []string{"objdump", "nm", "readelf", "strace"},
			Packages: map[string][]string{
				"apt": {"binutils", "strace", "valgrind"},
				"dnf": {"binutils", "strace", "valgrind"},
			},
			MinDiskMB: 300,
		},
		{
			ID:            "flutter",
			DisplayName:   "Flutter & Dart Multi-Platform SDK",
			Description:   "Cross-platform iOS/macOS/Windows/Android/Linux/Web Flutter SDK and Dart CLI.",
			Layer:         ToolchainLayerUserSpace,
			RiskTier:      "B",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest, CategoryQuality},
			ProbeBinaries: []string{"flutter", "dart"},
			MinDiskMB:     2500,
		},
		{
			ID:            "android-sdk",
			DisplayName:   "Android SDK Command-Line & Platform Tools",
			Description:   "Android SDK command-line tools, adb, apksigner, and bundletool for Android builds and device testing.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest, CategoryDiag},
			ProbeBinaries: []string{"adb", "sdkmanager", "apksigner", "bundletool"},
			Packages: map[string][]string{
				"apt":    {"android-sdk-platform-tools"},
				"brew":   {"android-commandlinetools", "bundletool"},
				"winget": {"Google.PlatformTools"},
			},
			MinDiskMB: 3000,
		},
		{
			ID:            "apple-xcode-cli",
			DisplayName:   "Apple Xcode Command Line Tools (macOS / iOS)",
			Description:   "macOS/iOS native build, simulator test, signing, and notarization CLI tools (macOS hosts only).",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest, CategoryQuality},
			ProbeBinaries: []string{"xcodebuild", "xcrun", "codesign", "swift"},
			Packages: map[string][]string{
				"brew": {"swiftlint", "xcbeautify"},
			},
			MinDiskMB: 2000,
		},
		{
			ID:            "windows-app-sdk",
			DisplayName:   "Windows Native Build & Store Packaging Tools",
			Description:   "Windows MSBuild, Authenticode signing, MSIX packaging, WinGet, and Microsoft Store CLI tools.",
			Layer:         ToolchainLayerSystemPkg,
			RiskTier:      "C",
			Categories:    []CommandCategory{CategoryEnv, CategoryBuild, CategoryTest},
			ProbeBinaries: []string{"msbuild", "signtool", "wingetcreate", "msstore"},
			Packages: map[string][]string{
				"winget": {"Microsoft.VisualStudio.2022.BuildTools", "Microsoft.WingetCreate"},
			},
			MinDiskMB: 3500,
		},
	}
}

// LookupToolchain returns a curated toolchain specification by normalized ID.
func LookupToolchain(rawID string) (ToolchainSpec, bool) {
	id := strings.ToLower(strings.TrimSpace(rawID))
	for _, spec := range BuiltinToolchains() {
		if spec.ID == id {
			return spec, true
		}
	}
	return ToolchainSpec{}, false
}

// ValidateToolchainVersion rejects shell metacharacters, whitespace, path traversal, or oversized versions.
func ValidateToolchainVersion(raw string) error {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil
	}
	if len(v) > 48 {
		return fmt.Errorf("toolchain version %q exceeds 48 characters", raw)
	}
	if strings.Contains(v, "..") || strings.HasPrefix(v, "-") {
		return fmt.Errorf("toolchain version %q is invalid", raw)
	}
	for _, r := range v {
		ok := (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '.' || r == '-' || r == '_' || r == '+'
		if !ok {
			return fmt.Errorf("toolchain version %q contains disallowed character %q", raw, r)
		}
	}
	return nil
}

// ResolvePackagesForManager returns the exact allowlisted OS package list for a system_pkg toolchain.
func ResolvePackagesForManager(rawID, rawMgr string) ([]string, error) {
	spec, ok := LookupToolchain(rawID)
	if !ok {
		return nil, fmt.Errorf("%s: unknown toolchain %q", ErrCodeToolchainUnknown, rawID)
	}
	if spec.Layer != ToolchainLayerSystemPkg {
		return nil, nil
	}
	mgr := strings.ToLower(strings.TrimSpace(rawMgr))
	pkgs, exists := spec.Packages[mgr]
	if !exists || len(pkgs) == 0 {
		return nil, fmt.Errorf("%s: toolchain %q is not mapped for package manager %q", ErrCodeToolchainInstallDenied, spec.ID, rawMgr)
	}
	return slices.Clone(pkgs), nil
}

// PlanToolchainInstall validates requested toolchain IDs and optional version pins, enforcing
// the opt-in system package manager gate and computing disk & approval requirements.
func PlanToolchainInstall(ids []string, versions map[string]string, pkgManager string, allowSystemPkg bool) (ToolchainInstallPlan, error) {
	if len(ids) == 0 {
		return ToolchainInstallPlan{}, fmt.Errorf("%s: at least one toolchain id is required", ErrCodeInvalidParams)
	}
	seen := make(map[string]bool, len(ids))
	plan := ToolchainInstallPlan{
		Items:           make([]ToolchainPlanItem, 0, len(ids)),
		HighestRiskTier: "B",
	}
	for _, rawID := range ids {
		spec, ok := LookupToolchain(rawID)
		if !ok {
			return ToolchainInstallPlan{}, fmt.Errorf("%s: unknown toolchain %q (use dev_env action='list_catalog' to inspect supported IDs)", ErrCodeToolchainUnknown, rawID)
		}
		if seen[spec.ID] {
			continue
		}
		seen[spec.ID] = true

		ver := ""
		if versions != nil {
			ver = strings.TrimSpace(versions[spec.ID])
			if err := ValidateToolchainVersion(ver); err != nil {
				return ToolchainInstallPlan{}, fmt.Errorf("%s: %w", ErrCodeInvalidParams, err)
			}
		}

		item := ToolchainPlanItem{
			ID:            spec.ID,
			Layer:         spec.Layer,
			RiskTier:      spec.RiskTier,
			Version:       ver,
			ProbeBinaries: slices.Clone(spec.ProbeBinaries),
			MinDiskMB:     spec.MinDiskMB,
		}
		if spec.Layer == ToolchainLayerSystemPkg {
			if !allowSystemPkg {
				return ToolchainInstallPlan{}, fmt.Errorf("%s: toolchain %q requires system package manager installation (allow_system_pkg_install=false)", ErrCodeToolchainInstallDenied, spec.ID)
			}
			pkgs, err := ResolvePackagesForManager(spec.ID, pkgManager)
			if err != nil {
				return ToolchainInstallPlan{}, err
			}
			item.PackageManager = strings.ToLower(strings.TrimSpace(pkgManager))
			item.Packages = pkgs
			item.RequiresOOBApprove = true
			plan.HighestRiskTier = "C"
			plan.RequiresOOBApprove = true
		}
		plan.TotalMinDiskMB += spec.MinDiskMB
		plan.Items = append(plan.Items, item)
	}
	return plan, nil
}
