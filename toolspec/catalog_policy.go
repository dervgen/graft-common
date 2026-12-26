package toolspec

import "github.com/dervgen/graft-common/workspace"

// ToolAnnotations conveys MCP behavioral hints to Gemini Web.
type ToolAnnotations struct {
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
	Title           string `json:"title,omitempty"`
}

// ToolSpec describes one MCP tool exposed by graft to Gemini Web.
type ToolSpec struct {
	Annotations  ToolAnnotations          `json:"annotations"`
	InputSchema  map[string]any           `json:"inputSchema"`
	OutputSchema map[string]any           `json:"output_schema,omitempty"`
	Name         string                   `json:"name"`
	Description  string                   `json:"description"`
	RequiredMode workspace.PermissionMode `json:"-"`
}

func boolPtr(v bool) *bool {
	return &v
}

func readOnlyToolAnnotations(title string) ToolAnnotations {
	return ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    boolPtr(true),
		DestructiveHint: boolPtr(false),
		IdempotentHint:  boolPtr(true),
		OpenWorldHint:   boolPtr(false),
	}
}

func destructiveToolAnnotations(title string) ToolAnnotations {
	return ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    boolPtr(false),
		DestructiveHint: boolPtr(true),
		IdempotentHint:  boolPtr(false),
		OpenWorldHint:   boolPtr(false),
	}
}

// CapabilityPolicy holds unified opt-in MCP capability flags with positive Allow* polarity.
type CapabilityPolicy struct {
	AllowMCPGitHubRead  *bool
	AllowMCPGitHubWrite *bool
	AllowMCPFork        bool
	AllowMCPGitHub      bool
	AllowMCPInitEnv     bool
	AllowMCPSSH         bool
	AllowMCPColab       bool
	AllowMCPFleet       bool
}

// ResolveGitHub computes effective read and write GitHub MCP permissions.
func (p CapabilityPolicy) ResolveGitHub() (allowRead, allowWrite bool) {
	return ResolveGitHubCapabilities(p.AllowMCPGitHub, p.AllowMCPGitHubRead, p.AllowMCPGitHubWrite)
}

// ResolveGitHubForMode computes effective read/write GitHub MCP permissions clamped to mode.
func (p CapabilityPolicy) ResolveGitHubForMode(mode workspace.PermissionMode) (allowRead, allowWrite bool) {
	allowRead, allowWrite = p.ResolveGitHub()
	if !mode.Allows(workspace.ModeWrite) {
		allowWrite = false
	}
	return allowRead, allowWrite
}

// ToMap returns the JSON wire capabilities map exposed by list_workspaces and /api/v1/connection-info.
func (p CapabilityPolicy) ToMap() map[string]bool {
	ghRead, ghWrite := p.ResolveGitHub()
	return map[string]bool{
		"allow_mcp_fork":         p.AllowMCPFork,
		"allow_mcp_github":       ghRead || ghWrite,
		"allow_mcp_github_read":  ghRead,
		"allow_mcp_github_write": ghWrite,
		"allow_mcp_initenv":      p.AllowMCPInitEnv,
		"allow_mcp_ssh":          p.AllowMCPSSH,
		"allow_mcp_colab":        p.AllowMCPColab,
		"allow_mcp_fleet":        p.AllowMCPFleet,
	}
}

// ResolveGitHubCapabilities computes effective read vs write GitHub MCP permissions while
// preserving backwards compatibility with AllowMCPGitHub when granular overrides are nil.
func ResolveGitHubCapabilities(allowAll bool, readOverride, writeOverride *bool) (allowRead, allowWrite bool) {
	allowRead = allowAll
	if readOverride != nil {
		allowRead = *readOverride
	}
	allowWrite = allowAll
	if writeOverride != nil {
		allowWrite = *writeOverride
	}
	return allowRead, allowWrite
}

// CatalogWithCapabilityOptions returns the tool catalog filtered by granular GitHub read/write,
// InitEnv, SSH, Colab, and Fleet capability flags.
func CatalogWithCapabilityOptions(opts CapabilityPolicy) []ToolSpec {
	base := DefaultCatalog()
	out := make([]ToolSpec, 0, len(base)+18)
	out = append(out, base...)
	ghRead, ghWrite := opts.ResolveGitHub()
	if ghRead {
		out = append(out, GitHubReadCatalog()...)
	}
	if ghWrite {
		out = append(out, GitHubWriteCatalog()...)
	}
	if opts.AllowMCPInitEnv {
		out = append(out, InitEnvCatalog()...)
	}
	if opts.AllowMCPSSH {
		out = append(out, SSHRemoteCatalog()...)
	}
	if opts.AllowMCPColab {
		out = append(out, ColabCatalog()...)
	}
	if opts.AllowMCPFleet {
		out = append(out, FleetCatalog()...)
	}
	return out
}

// GitHubCatalog returns all 8 opt-in MCP tools bridging host-managed GitHub keyring, issues & PR operations.
func GitHubCatalog() []ToolSpec {
	out := make([]ToolSpec, 0, 8)
	out = append(out, GitHubReadCatalog()...)
	out = append(out, GitHubWriteCatalog()...)
	return out
}

// FilterByMode returns only tools permitted under maxMode.
func FilterByMode(catalog []ToolSpec, maxMode workspace.PermissionMode) []ToolSpec {
	out := make([]ToolSpec, 0, len(catalog))
	for _, spec := range catalog {
		if maxMode.Allows(spec.RequiredMode) {
			out = append(out, spec)
		}
	}
	return out
}

// FindSpec looks up a tool specification by name.
func FindSpec(catalog []ToolSpec, name string) (ToolSpec, bool) {
	for _, spec := range catalog {
		if spec.Name == name {
			return spec, true
		}
	}
	return ToolSpec{}, false
}
