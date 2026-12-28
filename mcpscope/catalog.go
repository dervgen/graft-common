// Package mcpscope defines the canonical 19-scope MCP permission vocabulary,
// implication/denial closures, 54+ tool and dual-mode action mappings, OAuth scope
// parsing, and per-agent MCP scope policy helpers shared by graft-server and graft-client.
package mcpscope

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

// Canonical 19 atomic MCP scope identifiers (mcp:<domain>:<action>).
const (
	ScopeRoutingRead    = "mcp:routing:read"
	ScopeRoutingMode    = "mcp:routing:mode"
	ScopeWorkspaceRead  = "mcp:workspace:read"
	ScopeWorkspaceWrite = "mcp:workspace:write"
	ScopeDevRead        = "mcp:dev:read"
	ScopeDevExec        = "mcp:dev:exec"
	ScopeDevActions     = "mcp:dev:actions"
	ScopeDevRelease     = "mcp:dev:release"
	ScopeVCSRead        = "mcp:vcs:read"
	ScopeVCSWrite       = "mcp:vcs:write"
	ScopeFleetRead      = "mcp:fleet:read"
	ScopeFleetWrite     = "mcp:fleet:write"
	ScopePluginsUse     = "mcp:plugins:use"
	ScopePluginsManage  = "mcp:plugins:manage"
	ScopeRemoteSSH      = "mcp:remote:ssh"
	ScopeRemoteColab    = "mcp:remote:colab"
	ScopeConfigRead     = "mcp:config:read"
	ScopeConfigWrite    = "mcp:config:write"
	ScopeLegacyExec     = "mcp:legacy:exec"

	// OAuth umbrella aliases preserved for Gemini Web / Claude Web compatibility.
	AliasMCP  = "mcp"
	AliasRead = "read"
)

// ErrInvalidScope indicates an unknown or malformed MCP scope identifier.
var ErrInvalidScope = errors.New("mcpscope: invalid scope")

// ScopeDef describes one canonical atomic MCP scope.
type ScopeDef struct {
	ID          string                   `json:"id"`
	Domain      string                   `json:"domain"`
	Title       string                   `json:"title"`
	Description string                   `json:"description"`
	MinMode     workspace.PermissionMode `json:"min_mode"`
	Implies     []string                 `json:"implies,omitempty"`
	Tools       []string                 `json:"tools,omitempty"`
	IsConfig    bool                     `json:"is_config,omitempty"`
	IsLegacy    bool                     `json:"is_legacy,omitempty"`
}

// ScopeSet is a set of canonical atomic scope identifiers.
type ScopeSet map[string]struct{}

// Clone returns a shallow copy of s.
func (s ScopeSet) Clone() ScopeSet {
	if len(s) == 0 {
		return ScopeSet{}
	}
	out := make(ScopeSet, len(s))
	for k := range s {
		out[k] = struct{}{}
	}
	return out
}

// Has reports whether s contains canonical scope id.
func (s ScopeSet) Has(id string) bool {
	if len(s) == 0 {
		return false
	}
	_, ok := s[strings.ToLower(strings.TrimSpace(id))]
	return ok
}

// Sorted returns a deterministic sorted slice of all scope IDs in s.
func (s ScopeSet) Sorted() []string {
	if len(s) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Intersect returns a new ScopeSet containing only scopes present in both s and other.
func (s ScopeSet) Intersect(other ScopeSet) ScopeSet {
	if len(s) == 0 || len(other) == 0 {
		return ScopeSet{}
	}
	out := make(ScopeSet)
	for k := range s {
		if _, ok := other[k]; ok {
			out[k] = struct{}{}
		}
	}
	return out
}

// NewScopeSet builds a ScopeSet from canonical scope IDs (ignoring unknown or empty strings).
func NewScopeSet(ids ...string) ScopeSet {
	out := make(ScopeSet, len(ids))
	for _, raw := range ids {
		id := strings.ToLower(strings.TrimSpace(raw))
		if _, ok := catalogByID[id]; ok {
			out[id] = struct{}{}
		}
	}
	return out
}

const (
	domainDev = "dev"

	toolWorkspaceNotes      = "workspace_notes"
	toolSandboxManage       = "sandbox_manage"
	toolGitHubActions       = "github_actions"
	toolFleetManage         = "fleet_manage"
	toolReviewLedger        = "review_ledger"
	toolPluginManage        = "plugin_manage"
	toolAgentConfigApply    = "agent_config_apply"
	toolAgentConfigPreset   = "agent_config_set_preset"
	toolAgentConfigLimits   = "agent_config_set_limits"
	toolAgentConfigToggle   = "agent_config_toggle_capabilities"
	toolAgentConfigProfiles = "agent_config_profiles"
	toolAgentConfigPermRule = "agent_config_permission_rule"
	toolAgentGitAccount     = "agent_git_account"
	toolAgentPermPolicy     = "agent_permission_policy"
	toolAgentPluginManage   = "agent_plugin_manage"
	toolAgentControl        = "agent_control"
)

var canonicalCatalog = []ScopeDef{
	{
		ID:          ScopeRoutingRead,
		Domain:      "routing",
		Title:       "Agent & Session Discovery",
		Description: "Discover agents, select active session agent, inspect diagnostics, and list/close own MCP sessions.",
		MinMode:     workspace.ModeRead,
		Tools:       []string{"list_agents", "select_agent", "list_sessions", "close_session", "get_agent_diagnostics"},
	},
	{
		ID:          ScopeRoutingMode,
		Domain:      "routing",
		Title:       "Temporary Mode Grants & Approvals",
		Description: "Request or inspect RFC-0020 temporary mode grants and async approval tickets.",
		MinMode:     workspace.ModeRead,
		Implies:     []string{ScopeRoutingRead},
		Tools:       []string{"agent_mode"},
	},
	{
		ID:          ScopeWorkspaceRead,
		Domain:      "workspace",
		Title:       "Workspace & Sandbox Read",
		Description: "Inspect workspaces, fork isolated session copies, read/search files, and view sandbox status or trash.",
		MinMode:     workspace.ModeRead,
		Tools:       []string{"list_workspaces", "fork_workspace", "workspace_context", "list_files", "read_file", "search_text", "inspect_file", toolWorkspaceNotes, toolSandboxManage},
	},
	{
		ID:          ScopeWorkspaceWrite,
		Domain:      "workspace",
		Title:       "Workspace & Sandbox Write",
		Description: "Edit files, maintain workspace notes, manage workdirs/worktrees, and run sandbox cleanup/pin/limit mutations.",
		MinMode:     workspace.ModeWrite,
		Implies:     []string{ScopeWorkspaceRead},
		Tools:       []string{"edit_file", toolWorkspaceNotes, "create_workdir", "add_worktree", "remove_worktree", "delete_workdir", "prune_workdirs", toolSandboxManage},
	},
	{
		ID:          ScopeDevRead,
		Domain:      domainDev,
		Title:       "Dev Tasks & Actions Discovery",
		Description: "Poll async task status and list local extensions or repository playbooks.",
		MinMode:     workspace.ModeRead,
		Tools:       []string{"task_status", "list_actions"},
	},
	{
		ID:          ScopeDevExec,
		Domain:      domainDev,
		Title:       "Sandboxed Build, Test & Toolchain Execution",
		Description: "Run builds, tests, lint/typecheck, formatting, recipes, dependency installs, dev_env, init_workspace_env, custom commands, and task cancellation.",
		MinMode:     workspace.ModeExec,
		Implies:     []string{ScopeDevRead},
		Tools:       []string{"build_project", "run_tests", "run_check", "format_code", "run_recipe", "manage_deps", "run_custom", "dev_env", "init_workspace_env", "task_cancel"},
	},
	{
		ID:          ScopeDevActions,
		Domain:      domainDev,
		Title:       "Local Extensions & Playbook Execution",
		Description: "Execute RFC-0030 local extension scripts and trust-pinned repository playbooks via run_action.",
		MinMode:     workspace.ModeExec,
		Implies:     []string{ScopeDevRead},
		Tools:       []string{"run_action"},
	},
	{
		ID:          ScopeDevRelease,
		Domain:      domainDev,
		Title:       "Package Publishing & Releases",
		Description: "Publish packages/artifacts and create GitHub/GitLab releases.",
		MinMode:     workspace.ModeExec,
		Implies:     []string{ScopeVCSRead},
		Tools:       []string{"package_publish", "github_release"},
	},
	{
		ID:          ScopeVCSRead,
		Domain:      "vcs",
		Title:       "Git & Forge Read",
		Description: "Inspect local Git state and read/clone GitHub/GitLab repositories, PRs, issues, and search results.",
		MinMode:     workspace.ModeRead,
		Tools:       []string{"git_inspect", "github_list_repos", "github_clone", "github_pr_status", "github_issue", "github_search", toolGitHubActions},
	},
	{
		ID:          ScopeVCSWrite,
		Domain:      "vcs",
		Title:       "Git & Forge Write",
		Description: "Manage branches/commits, submit/rebase/comment/review/merge PRs, manage issues, and trigger CI actions.",
		MinMode:     workspace.ModeWrite,
		Implies:     []string{ScopeVCSRead},
		Tools:       []string{"git_manage", "github_submit_pr", "github_merge_pr", "github_rebase", "github_pr_comment", "github_issue_manage", "github_pr_manage", "github_pr_review", toolGitHubActions},
	},
	{
		ID:          ScopeFleetRead,
		Domain:      "fleet",
		Title:       "Multi-Repo Fleet Read",
		Description: "Inspect multi-repo fleets and read persistent review ledgers.",
		MinMode:     workspace.ModeRead,
		Tools:       []string{"fleet_inspect", toolFleetManage, toolReviewLedger},
	},
	{
		ID:          ScopeFleetWrite,
		Domain:      "fleet",
		Title:       "Multi-Repo Fleet Write",
		Description: "Modify fleet definitions and write entries to persistent review ledgers.",
		MinMode:     workspace.ModeWrite,
		Implies:     []string{ScopeFleetRead},
		Tools:       []string{toolFleetManage, toolReviewLedger},
	},
	{
		ID:          ScopePluginsUse,
		Domain:      "plugins",
		Title:       "MCP Plugins & Federated Tools",
		Description: "Invoke agent-advertised ext_* plugin tools, federated upstream tools, and read-only plugin_manage catalog/list actions.",
		MinMode:     workspace.ModeRead,
		Tools:       []string{"ext_*", toolPluginManage},
	},
	{
		ID:          ScopePluginsManage,
		Domain:      "plugins",
		Title:       "Plugin Lifecycle Management (/mcp/v1)",
		Description: "Install, enable, disable, and uninstall curated MCP plugins on /mcp/v1 via plugin_manage.",
		MinMode:     workspace.ModeWrite,
		Implies:     []string{ScopePluginsUse},
		Tools:       []string{toolPluginManage},
	},
	{
		ID:          ScopeRemoteSSH,
		Domain:      "remote",
		Title:       "Remote SSH Runners",
		Description: "List remote SSH targets and execute categorized tasks via SSH (/mcp/dev/v1 only).",
		MinMode:     workspace.ModeExec,
		Tools:       []string{"ssh_list_targets", "ssh_run_task"},
	},
	{
		ID:          ScopeRemoteColab,
		Domain:      "remote",
		Title:       "Google Colab GPU Runners",
		Description: "List, allocate, run tasks on, and release Google Colab GPU leases (/mcp/dev/v1 only).",
		MinMode:     workspace.ModeExec,
		Tools:       []string{"colab_list", "colab_apply", "colab_run_task", "colab_release"},
	},
	{
		ID:          ScopeConfigRead,
		Domain:      "config",
		Title:       "Remote Agent Config Read",
		Description: "Read redacted graft-agent configuration, proposals, revisions, and MCP resources (graft://*).",
		MinMode:     workspace.ModeRead,
		IsConfig:    true,
		Tools:       []string{"agent_config_get", "agent_config_plan", toolAgentConfigApply, toolAgentConfigPreset, toolAgentConfigLimits, toolAgentConfigToggle, toolAgentConfigProfiles, toolAgentConfigPermRule, toolAgentGitAccount, toolAgentPermPolicy, toolAgentPluginManage, toolAgentControl},
	},
	{
		ID:          ScopeConfigWrite,
		Domain:      "config",
		Title:       "Remote Agent Config Write",
		Description: "Apply remote graft-agent configuration patches, secret tickets, policy updates, and control actions.",
		MinMode:     workspace.ModeWrite,
		Implies:     []string{ScopeConfigRead},
		IsConfig:    true,
		Tools:       []string{toolAgentConfigApply, toolAgentConfigPreset, toolAgentConfigLimits, toolAgentConfigToggle, toolAgentConfigProfiles, toolAgentConfigPermRule, toolAgentGitAccount, toolAgentPermPolicy, toolAgentPluginManage, "agent_runner_manage", toolAgentControl},
	},
	{
		ID:          ScopeLegacyExec,
		Domain:      "legacy",
		Title:       "Legacy Command Aliases",
		Description: "Deprecated run_command, ssh_exec, and colab_exec aliases (only when capabilities.allow_legacy_run_command is enabled).",
		MinMode:     workspace.ModeExec,
		IsLegacy:    true,
		Tools:       []string{"run_command", "ssh_exec", "colab_exec"},
	},
}

var (
	catalogByID    map[string]ScopeDef
	impliedByIndex map[string][]string
)

func init() {
	catalogByID = make(map[string]ScopeDef, len(canonicalCatalog))
	impliedByIndex = make(map[string][]string, len(canonicalCatalog))
	for _, def := range canonicalCatalog {
		catalogByID[def.ID] = def
		for _, child := range def.Implies {
			impliedByIndex[child] = append(impliedByIndex[child], def.ID)
		}
	}
}

// Catalog returns a deep copy of all 19 canonical atomic ScopeDef entries in canonical order.
func Catalog() []ScopeDef {
	out := make([]ScopeDef, len(canonicalCatalog))
	for i, d := range canonicalCatalog {
		d.Implies = slices.Clone(d.Implies)
		d.Tools = slices.Clone(d.Tools)
		out[i] = d
	}
	return out
}

// Lookup returns the ScopeDef for a canonical atomic scope ID.
func Lookup(id string) (ScopeDef, bool) {
	d, ok := catalogByID[strings.ToLower(strings.TrimSpace(id))]
	if !ok {
		return ScopeDef{}, false
	}
	d.Implies = slices.Clone(d.Implies)
	d.Tools = slices.Clone(d.Tools)
	return d, true
}

// IsValidAtomic reports whether raw is one of the 19 canonical atomic scope IDs.
func IsValidAtomic(raw string) bool {
	_, ok := catalogByID[strings.ToLower(strings.TrimSpace(raw))]
	return ok
}

// AllAtomicScopes returns all 19 canonical atomic scope IDs.
func AllAtomicScopes() []string {
	out := make([]string, len(canonicalCatalog))
	for i, d := range canonicalCatalog {
		out[i] = d.ID
	}
	return out
}

// AllStandardScopes returns all 16 non-config, non-legacy atomic scope IDs.
func AllStandardScopes() []string {
	out := make([]string, 0, len(canonicalCatalog))
	for _, d := range canonicalCatalog {
		if d.IsConfig || d.IsLegacy {
			continue
		}
		out = append(out, d.ID)
	}
	return out
}

// AllReadScopes returns all non-config read-level atomic scopes expanded by the "read" OAuth alias.
func AllReadScopes() []string {
	return []string{
		ScopeRoutingRead,
		ScopeWorkspaceRead,
		ScopeDevRead,
		ScopeVCSRead,
		ScopeFleetRead,
		ScopePluginsUse,
	}
}

// NormalizeAtomicList validates, deduplicates, and sorts a list of atomic scope IDs.
// Unknown scopes fail closed with ErrInvalidScope.
func NormalizeAtomicList(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		id := strings.ToLower(strings.TrimSpace(item))
		if id == "" {
			continue
		}
		if _, ok := catalogByID[id]; !ok {
			return nil, fmt.Errorf("%w: unknown scope %q", ErrInvalidScope, item)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}

// ExpandImplications returns the transitive closure of atomic scopes including all implied sub-scopes.
func ExpandImplications(scopes []string) ScopeSet {
	out := make(ScopeSet, len(scopes))
	queue := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		id := strings.ToLower(strings.TrimSpace(raw))
		if _, ok := catalogByID[id]; !ok {
			continue
		}
		if _, exists := out[id]; !exists {
			out[id] = struct{}{}
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range catalogByID[cur].Implies {
			if _, exists := out[child]; !exists {
				out[child] = struct{}{}
				queue = append(queue, child)
			}
		}
	}
	return out
}

// ExpandDenies returns the upward transitive closure of denied scopes:
// denying a base scope (e.g. mcp:vcs:read) also denies higher scopes that imply it (e.g. mcp:vcs:write).
func ExpandDenies(scopes []string) ScopeSet {
	out := make(ScopeSet, len(scopes))
	queue := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		id := strings.ToLower(strings.TrimSpace(raw))
		if _, ok := catalogByID[id]; !ok {
			continue
		}
		if _, exists := out[id]; !exists {
			out[id] = struct{}{}
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, parent := range impliedByIndex[cur] {
			if _, exists := out[parent]; !exists {
				out[parent] = struct{}{}
				queue = append(queue, parent)
			}
		}
	}
	return out
}

// ParsedOAuthScope represents a validated OAuth scope string distinguishing
// umbrella aliases ("mcp", "read") from explicit atomic scopes.
type ParsedOAuthScope struct {
	ExpandedScopes  ScopeSet
	Normalized      string
	TokenMaxMode    workspace.PermissionMode
	ExplicitAtomics []string
	HasMCPAlias     bool
	HasReadAlias    bool
}

// ParseOAuthScope parses and validates an OAuth space-delimited scope string.
// Empty input defaults to the umbrella "mcp" alias for backward compatibility.
// Unknown scopes or disabled config scopes fail closed with ErrInvalidScope.
func ParseOAuthScope(raw string, allowConfigRead, allowConfigWrite bool) (ParsedOAuthScope, error) {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(raw)))
	if len(fields) == 0 {
		fields = []string{AliasMCP}
	}

	var hasMCP, hasRead bool
	explicitSet := make(map[string]struct{})
	for _, tok := range fields {
		switch tok {
		case AliasMCP:
			hasMCP = true
		case AliasRead:
			hasRead = true
		default:
			def, ok := catalogByID[tok]
			if !ok {
				return ParsedOAuthScope{}, fmt.Errorf("%w: unsupported oauth scope %q", ErrInvalidScope, tok)
			}
			if def.ID == ScopeConfigRead && !allowConfigRead {
				return ParsedOAuthScope{}, fmt.Errorf("%w: config scope %q is disabled", ErrInvalidScope, tok)
			}
			if def.ID == ScopeConfigWrite && (!allowConfigRead || !allowConfigWrite) {
				return ParsedOAuthScope{}, fmt.Errorf("%w: config scope %q is disabled", ErrInvalidScope, tok)
			}
			explicitSet[def.ID] = struct{}{}
		}
	}

	if _, hasCW := explicitSet[ScopeConfigWrite]; hasCW {
		explicitSet[ScopeConfigRead] = struct{}{}
	}

	explicit := make([]string, 0, len(explicitSet))
	for id := range explicitSet {
		explicit = append(explicit, id)
	}
	slices.Sort(explicit)

	normParts := make([]string, 0, len(explicit)+2)
	if hasMCP {
		normParts = append(normParts, AliasMCP)
	} else if hasRead {
		normParts = append(normParts, AliasRead)
	}
	normParts = append(normParts, explicit...)

	rawExpand := make([]string, 0, len(explicit)+len(canonicalCatalog))
	if hasMCP {
		rawExpand = append(rawExpand, AllStandardScopes()...)
		rawExpand = append(rawExpand, ScopeLegacyExec)
	} else if hasRead {
		rawExpand = append(rawExpand, AllReadScopes()...)
	}
	rawExpand = append(rawExpand, explicit...)
	expanded := ExpandImplications(rawExpand)

	maxMode := workspace.ModeRead
	if hasMCP {
		maxMode = workspace.ModeExec
	} else {
		for _, id := range explicit {
			if def, ok := catalogByID[id]; ok {
				if modeRank(def.MinMode) > modeRank(maxMode) {
					maxMode = def.MinMode
				}
			}
		}
		if len(explicit) > 0 && onlyConfigScopes(explicit) {
			maxMode = workspace.ModeRead
		}
	}

	return ParsedOAuthScope{
		Normalized:      strings.Join(normParts, " "),
		HasMCPAlias:     hasMCP,
		HasReadAlias:    hasRead && !hasMCP,
		ExplicitAtomics: explicit,
		ExpandedScopes:  expanded,
		TokenMaxMode:    maxMode,
	}, nil
}

func onlyConfigScopes(ids []string) bool {
	for _, id := range ids {
		if !catalogByID[id].IsConfig {
			return false
		}
	}
	return true
}

func modeRank(m workspace.PermissionMode) int {
	switch m {
	case workspace.ModeExec:
		return 3
	case workspace.ModeWrite:
		return 2
	case workspace.ModeRead:
		return 1
	default:
		return 0
	}
}

// ParseScopeStringForPrincipal validates an already-issued token's scope claim without
// requiring server config flags (config flags are enforced at runtime).
func ParseScopeStringForPrincipal(raw string) (ParsedOAuthScope, error) {
	if strings.TrimSpace(raw) == "" {
		return ParsedOAuthScope{}, fmt.Errorf("%w: empty scope claim", ErrInvalidScope)
	}
	return ParseOAuthScope(raw, true, true)
}

// ClientAllowsScope reports whether a client's AllowedScope ceiling covers requestedScope.
func ClientAllowsScope(allowedRaw, requestedRaw string) bool {
	if strings.TrimSpace(allowedRaw) == "" {
		allowedRaw = AliasMCP
	}
	allowed, err := ParseOAuthScope(allowedRaw, true, true)
	if err != nil {
		return false
	}
	req, err := ParseOAuthScope(requestedRaw, true, true)
	if err != nil {
		return false
	}
	if req.HasMCPAlias && !allowed.HasMCPAlias {
		for _, std := range AllStandardScopes() {
			if !allowed.ExpandedScopes.Has(std) {
				return false
			}
		}
	}
	if req.HasReadAlias && !allowed.HasMCPAlias && !allowed.HasReadAlias {
		for _, rd := range AllReadScopes() {
			if !allowed.ExpandedScopes.Has(rd) {
				return false
			}
		}
	}
	for _, atom := range req.ExplicitAtomics {
		if !allowed.ExpandedScopes.Has(atom) {
			return false
		}
	}
	return true
}

// PrincipalScopeCovers reports whether a space-delimited scope string covers wanted scope.
func PrincipalScopeCovers(principalScope, wanted string) bool {
	w := strings.ToLower(strings.TrimSpace(wanted))
	if w == "" {
		return true
	}
	parsed, err := ParseScopeStringForPrincipal(principalScope)
	if err != nil {
		return false
	}
	switch w {
	case AliasMCP:
		return parsed.HasMCPAlias
	case AliasRead:
		if parsed.HasMCPAlias || parsed.HasReadAlias {
			return true
		}
		return len(parsed.ExpandedScopes) > 0
	default:
		return parsed.ExpandedScopes.Has(w)
	}
}

// SupportedOAuthScopes returns the ordered scopes_supported list for RFC 9728 / RFC 8414 metadata.
func SupportedOAuthScopes(allowConfigRead, allowConfigWrite, allowSSH, allowColab, allowLegacy bool) []string {
	out := []string{AliasMCP, AliasRead}
	for _, def := range canonicalCatalog {
		if def.ID == ScopeConfigRead && !allowConfigRead {
			continue
		}
		if def.ID == ScopeConfigWrite && (!allowConfigRead || !allowConfigWrite) {
			continue
		}
		if def.ID == ScopeRemoteSSH && !allowSSH {
			continue
		}
		if def.ID == ScopeRemoteColab && !allowColab {
			continue
		}
		if def.ID == ScopeLegacyExec && !allowLegacy {
			continue
		}
		out = append(out, def.ID)
	}
	return out
}
