package toolspec

import "strings"

// Industry-standard development semantic group identifiers (RFC-0027).
// DevUmbrellaGroup ("dev") expands to all 8 DevSubGroup* identifiers.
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

// AllDevSubGroups returns the 8 canonical SDLC sub-categories under the "dev" umbrella group.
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
			Description: "Hosted Git forge (GitHub/GitLab, gh-parity) issue, PR review, Actions CI, release, and search workflows.",
		},
		{
			ID:          DevSubGroupDiag,
			Parent:      DevUmbrellaGroup,
			Category:    CategoryDiag,
			Loop:        "inner",
			Description: "Read-only diagnostics, binary/GPU inspection, profiling, and async task control.",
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
		CategoryQuality, CategoryCheck, CategoryVCS, CategoryWorkflow, CategoryDiag:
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
