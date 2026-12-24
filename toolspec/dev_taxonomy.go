package toolspec

import "strings"

// Industry-standard development semantic group identifiers (RFC-0027).
// DevUmbrellaGroup ("dev") expands to all 9 DevSubGroup* identifiers.
// LegacyVCSGroupAlias ("vcs") remains a backward-compatible alias expanding
// to DevSubGroupVCS and DevSubGroupWorkflow.
const (
	DevUmbrellaGroup    = "dev"
	LegacyVCSGroupAlias = "vcs"

	DevSubGroupEnv      = "dev.env"
	DevSubGroupDeps     = "dev.deps"
	DevSubGroupBuild    = "dev.build"
	DevSubGroupTest     = "dev.test"
	DevSubGroupQuality  = "dev.quality"
	DevSubGroupVCS      = "dev.vcs"
	DevSubGroupWorkflow = "dev.workflow"
	DevSubGroupRelease  = "dev.release"
	DevSubGroupDiag     = "dev.diag"
)

// CommandCategory classifies a local execution command by SDLC intent and risk boundary.
type CommandCategory string

const (
	CategoryEnv      CommandCategory = "env"
	CategoryDeps     CommandCategory = "deps"
	CategoryBuild    CommandCategory = "build"
	CategoryTest     CommandCategory = "test"
	CategoryQuality  CommandCategory = "quality"
	CategoryCheck    CommandCategory = "check" // backward-compatible alias of CategoryQuality
	CategoryVCS      CommandCategory = "vcs"
	CategoryWorkflow CommandCategory = "workflow"
	CategoryRelease  CommandCategory = "release"
	CategoryDiag     CommandCategory = "diag"
)

// DevSubGroupInfo describes one canonical industry-standard sub-category under "dev".
type DevSubGroupInfo struct {
	ID          string          `json:"id"`
	Parent      string          `json:"parent"`
	Category    CommandCategory `json:"category"`
	Loop        string          `json:"loop"` // "inner" | "outer"
	Description string          `json:"description"`
}

// AllDevSubGroups returns the 9 canonical SDLC sub-categories under the "dev" umbrella group.
func AllDevSubGroups() []DevSubGroupInfo {
	return []DevSubGroupInfo{
		{
			ID:          DevSubGroupEnv,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryEnv,
			Loop:        "inner",
			Description: "Environment inspection and curated local toolchain/software provisioning.",
		},
		{
			ID:          DevSubGroupDeps,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryDeps,
			Loop:        "inner",
			Description: "Dependency verification, lockfile sync, and package lifecycle management.",
		},
		{
			ID:          DevSubGroupBuild,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryBuild,
			Loop:        "inner",
			Description: "Compilation, build orchestration, task recipes, and code generation.",
		},
		{
			ID:          DevSubGroupTest,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryTest,
			Loop:        "inner",
			Description: "Unit, integration, race, fuzz, benchmark, and coverage execution.",
		},
		{
			ID:          DevSubGroupQuality,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryQuality,
			Loop:        "inner",
			Description: "Static analysis, linting, typechecking, formatting, and SAST/SCA security checks.",
		},
		{
			ID:          DevSubGroupVCS,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryVCS,
			Loop:        "outer",
			Description: "Host-mediated local Git inspection and guarded branch/commit/stash/reset operations.",
		},
		{
			ID:          DevSubGroupWorkflow,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryWorkflow,
			Loop:        "outer",
			Description: "Hosted Git forge (GitHub/GitLab, gh-parity) issue, PR review, Actions CI, and search workflows.",
		},
		{
			ID:          DevSubGroupRelease,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryRelease,
			Loop:        "outer",
			Description: "Guarded artifact release and package publishing (GitHub Releases/assets, Go modules, npm/pnpm, Bazel BCR, PyPI, crates.io, Docker).",
		},
		{
			ID:          DevSubGroupDiag,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryDiag,
			Loop:        "inner",
			Description: "Read-only diagnostics, proxy/mirror connectivity probes, binary/GPU inspection, profiling, and async task control.",
		},
	}
}

// ExpandDevGroupAlias resolves "dev", "vcs", or an individual "dev.<subcat>" ID
// into its canonical dev sub-group IDs.
func ExpandDevGroupAlias(raw string) ([]string, bool) {
	id := strings.ToLower(strings.TrimSpace(raw))
	switch id {
	case DevUmbrellaGroup:
		subs := AllDevSubGroups()
		out := make([]string, 0, len(subs))
		for _, s := range subs {
			out = append(out, s.ID)
		}
		return out, true
	case LegacyVCSGroupAlias:
		return []string{DevSubGroupVCS, DevSubGroupWorkflow}, true
	}
	for _, s := range AllDevSubGroups() {
		if id == s.ID {
			return []string{s.ID}, true
		}
	}
	return nil, false
}

// NormalizeCommandCategory validates and normalizes a command category name.
// Legacy "check" is accepted and preserved or mapped via CanonicalCommandCategory.
func NormalizeCommandCategory(raw string) (CommandCategory, bool) {
	c := CommandCategory(strings.ToLower(strings.TrimSpace(raw)))
	switch c {
	case CategoryEnv, CategoryDeps, CategoryBuild, CategoryTest,
		CategoryQuality, CategoryCheck, CategoryVCS, CategoryWorkflow, CategoryRelease, CategoryDiag:
		return c, true
	default:
		return "", false
	}
}

// CanonicalCommandCategory maps backward-compatible aliases (e.g. "check" -> "quality").
func CanonicalCommandCategory(c CommandCategory) CommandCategory {
	if c == CategoryCheck {
		return CategoryQuality
	}
	return c
}

// MirrorEcosystemSpec describes a supported development ecosystem for proxy/mirror
// connectivity diagnostics and host-side mirror configuration (RFC-0027).
type MirrorEcosystemSpec struct {
	ID              string   `json:"id"`
	DisplayName     string   `json:"display_name"`
	ProbeURL        string   `json:"probe_url"`
	EnvVars         []string `json:"env_vars"`
	DefaultUpstream string   `json:"default_upstream"`
	CNMirrorPreset  string   `json:"cn_mirror_preset,omitempty"`
	ConfigFiles     []string `json:"config_files,omitempty"`
}

// CuratedMirrorEcosystems returns the canonical registry of ecosystems supported by
// dev_env net_diagnose, mirror_get/mirror_set, and proxy_get/proxy_set.
func CuratedMirrorEcosystems() []MirrorEcosystemSpec {
	return []MirrorEcosystemSpec{
		{
			ID:              "go",
			DisplayName:     "Go Module Proxy",
			ProbeURL:        "https://proxy.golang.org/",
			EnvVars:         []string{"GOPROXY", "GOSUMDB", "GOPRIVATE", "GONOSUMDB"},
			DefaultUpstream: "https://proxy.golang.org,direct",
			CNMirrorPreset:  "https://goproxy.cn,direct",
		},
		{
			ID:              "npm",
			DisplayName:     "npm / pnpm / yarn Registry",
			ProbeURL:        "https://registry.npmjs.org/-/ping",
			EnvVars:         []string{"NPM_CONFIG_REGISTRY", "npm_config_registry"},
			DefaultUpstream: "https://registry.npmjs.org/",
			CNMirrorPreset:  "https://registry.npmmirror.com/",
			ConfigFiles:     []string{".npmrc"},
		},
		{
			ID:              "bazel",
			DisplayName:     "Bazel / Bazelisk & BCR",
			ProbeURL:        "https://bcr.bazel.build/bazel_registry.json",
			EnvVars:         []string{"BAZELISK_BASE_URL", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"},
			DefaultUpstream: "https://bcr.bazel.build",
			ConfigFiles:     []string{".bazelrc.user", ".bazelversion"},
		},
		{
			ID:              "github",
			DisplayName:     "GitHub API & Git Remote",
			ProbeURL:        "https://api.github.com/zen",
			EnvVars:         []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "GH_HOST"},
			DefaultUpstream: "https://github.com",
		},
		{
			ID:              "docker",
			DisplayName:     "Docker / OCI Container Registry",
			ProbeURL:        "https://registry-1.docker.io/v2/",
			EnvVars:         []string{"DOCKER_HOST", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"},
			DefaultUpstream: "https://registry-1.docker.io",
			ConfigFiles:     []string{"/etc/docker/daemon.json"},
		},
		{
			ID:              "python",
			DisplayName:     "Python / uv / PyPI Index",
			ProbeURL:        "https://pypi.org/simple/",
			EnvVars:         []string{"UV_DEFAULT_INDEX", "PIP_INDEX_URL", "PIP_TRUSTED_HOST"},
			DefaultUpstream: "https://pypi.org/simple",
			CNMirrorPreset:  "https://pypi.tuna.tsinghua.edu.cn/simple",
		},
		{
			ID:              "rust",
			DisplayName:     "Rustup & crates.io",
			ProbeURL:        "https://index.crates.io/config.json",
			EnvVars:         []string{"RUSTUP_DIST_SERVER", "RUSTUP_UPDATE_ROOT", "CARGO_REGISTRIES_CRATES_IO_PROTOCOL"},
			DefaultUpstream: "https://static.rust-lang.org",
			CNMirrorPreset:  "https://rsproxy.cn",
			ConfigFiles:     []string{".cargo/config.toml"},
		},
	}
}

// FindMirrorEcosystem looks up a curated mirror ecosystem spec by ID (case-insensitive).
func FindMirrorEcosystem(id string) (MirrorEcosystemSpec, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	if key == "pnpm" || key == "yarn" || key == "bun" {
		key = "npm"
	}
	if key == "uv" || key == "pip" {
		key = "python"
	}
	if key == "cargo" {
		key = "rust"
	}
	for _, spec := range CuratedMirrorEcosystems() {
		if spec.ID == key {
			return spec, true
		}
	}
	return MirrorEcosystemSpec{}, false
}

// ReleaseTargetSpec describes a supported package/artifact release target under dev.release.
type ReleaseTargetSpec struct {
	ID              string `json:"id"`
	DisplayName     string `json:"display_name"`
	DefaultDryRun   bool   `json:"default_dry_run"`
	RequiresConfirm bool   `json:"requires_confirm"`
	HostCredential  string `json:"host_credential"`
	Description     string `json:"description"`
}

// CuratedReleaseTargets returns the canonical list of release targets supported by
// github_release and package_publish under dev.release (RFC-0027).
func CuratedReleaseTargets() []ReleaseTargetSpec {
	return []ReleaseTargetSpec{
		{
			ID:              "github",
			DisplayName:     "GitHub Releases & Assets",
			DefaultDryRun:   true,
			RequiresConfirm: true,
			HostCredential:  "github_pat",
			Description:     "Draft releases, upload binary/checksum assets, generate notes, and publish tags via host PAT.",
		},
		{
			ID:              "go",
			DisplayName:     "Go Module Tag & Proxy Index",
			DefaultDryRun:   true,
			RequiresConfirm: true,
			HostCredential:  "github_pat",
			Description:     "Validate SemVer tag, run go vet/test preflight, push signed/annotated tag, and warm GOPROXY index.",
		},
		{
			ID:              "npm",
			DisplayName:     "npm Registry Publish",
			DefaultDryRun:   true,
			RequiresConfirm: true,
			HostCredential:  "npm_token",
			Description:     "Run npm publish (--dry-run default, --provenance, --access, --tag) with host-injected token.",
		},
		{
			ID:              "pnpm",
			DisplayName:     "pnpm Workspace Package Publish",
			DefaultDryRun:   true,
			RequiresConfirm: true,
			HostCredential:  "npm_token",
			Description:     "Run pnpm [--filter <pkg>] publish (--dry-run default, --provenance) with host-injected token.",
		},
		{
			ID:              "bcr",
			DisplayName:     "Bazel Central Registry (BCR)",
			DefaultDryRun:   true,
			RequiresConfirm: true,
			HostCredential:  "github_pat",
			Description:     "Generate/verify modules/<name>/<ver> (MODULE.bazel, source.json SHA-256, presubmit.yml) and submit BCR PR.",
		},
		{
			ID:              "pypi",
			DisplayName:     "PyPI / uv Publish",
			DefaultDryRun:   true,
			RequiresConfirm: true,
			HostCredential:  "pypi_token",
			Description:     "Build sdist/wheel and publish via uv publish / twine with host-injected token.",
		},
		{
			ID:              "crates",
			DisplayName:     "crates.io Cargo Publish",
			DefaultDryRun:   true,
			RequiresConfirm: true,
			HostCredential:  "cargo_token",
			Description:     "Run cargo publish (--dry-run default) with host-injected registry token.",
		},
		{
			ID:              "docker",
			DisplayName:     "Docker / OCI Registry Push",
			DefaultDryRun:   true,
			RequiresConfirm: true,
			HostCredential:  "oci_registry",
			Description:     "Build and push OCI images/artifacts with digest verification via host-managed registry auth.",
		},
	}
}

// FindReleaseTarget looks up a curated release target spec by ID (case-insensitive).
func FindReleaseTarget(id string) (ReleaseTargetSpec, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	for _, spec := range CuratedReleaseTargets() {
		if spec.ID == key {
			return spec, true
		}
	}
	return ReleaseTargetSpec{}, false
}
