package mcpscope

import "strings"

const (
	actionList   = "list"
	actionGet    = "get"
	actionStatus = "status"
)

type toolScopeEntry struct {
	ReadScope  string
	WriteScope string
	ExtraScope string
}

var staticToolScopes = map[string]toolScopeEntry{
	// Routing & session tools (6)
	"list_agents":           {ReadScope: ScopeRoutingRead},
	"select_agent":          {ReadScope: ScopeRoutingRead},
	"list_sessions":         {ReadScope: ScopeRoutingRead},
	"close_session":         {ReadScope: ScopeRoutingRead},
	"get_agent_diagnostics": {ReadScope: ScopeRoutingRead},
	"agent_mode":            {ReadScope: ScopeRoutingMode},

	// Workspace & sandbox tools (15 core tools, including RFC-0033 sandbox_manage)
	"list_workspaces":   {ReadScope: ScopeWorkspaceRead},
	"fork_workspace":    {ReadScope: ScopeWorkspaceRead},
	"workspace_context": {ReadScope: ScopeWorkspaceRead},
	"list_files":        {ReadScope: ScopeWorkspaceRead},
	"read_file":         {ReadScope: ScopeWorkspaceRead},
	"search_text":       {ReadScope: ScopeWorkspaceRead},
	"inspect_file":      {ReadScope: ScopeWorkspaceRead},
	"edit_file":         {ReadScope: ScopeWorkspaceWrite},
	toolWorkspaceNotes:  {ReadScope: ScopeWorkspaceRead, WriteScope: ScopeWorkspaceWrite},
	"create_workdir":    {ReadScope: ScopeWorkspaceWrite},
	"add_worktree":      {ReadScope: ScopeWorkspaceWrite},
	"remove_worktree":   {ReadScope: ScopeWorkspaceWrite},
	"delete_workdir":    {ReadScope: ScopeWorkspaceWrite},
	"prune_workdirs":    {ReadScope: ScopeWorkspaceWrite},
	toolSandboxManage:   {ReadScope: ScopeWorkspaceRead, WriteScope: ScopeWorkspaceWrite},

	// Dev tools (15 core tools)
	"task_status":        {ReadScope: ScopeDevRead},
	"list_actions":       {ReadScope: ScopeDevRead},
	"build_project":      {ReadScope: ScopeDevExec},
	"run_tests":          {ReadScope: ScopeDevExec},
	"run_check":          {ReadScope: ScopeDevExec},
	"format_code":        {ReadScope: ScopeDevExec},
	"run_recipe":         {ReadScope: ScopeDevExec},
	"manage_deps":        {ReadScope: ScopeDevExec},
	"run_custom":         {ReadScope: ScopeDevExec},
	"dev_env":            {ReadScope: ScopeDevExec},
	"init_workspace_env": {ReadScope: ScopeDevExec},
	"task_cancel":        {ReadScope: ScopeDevExec},
	"run_action":         {ReadScope: ScopeDevActions},
	"package_publish":    {ReadScope: ScopeDevRelease},
	"github_release":     {ReadScope: ScopeDevRelease},

	// VCS & Forge tools (15 core tools)
	"git_inspect":         {ReadScope: ScopeVCSRead},
	"github_list_repos":   {ReadScope: ScopeVCSRead},
	"github_clone":        {ReadScope: ScopeVCSRead},
	"github_pr_status":    {ReadScope: ScopeVCSRead},
	"github_issue":        {ReadScope: ScopeVCSRead},
	"github_search":       {ReadScope: ScopeVCSRead},
	"git_manage":          {ReadScope: ScopeVCSWrite},
	"github_submit_pr":    {ReadScope: ScopeVCSWrite},
	"github_merge_pr":     {ReadScope: ScopeVCSWrite},
	"github_rebase":       {ReadScope: ScopeVCSWrite},
	"github_pr_comment":   {ReadScope: ScopeVCSWrite},
	"github_issue_manage": {ReadScope: ScopeVCSWrite},
	"github_pr_manage":    {ReadScope: ScopeVCSWrite},
	"github_pr_review":    {ReadScope: ScopeVCSWrite},
	toolGitHubActions:     {ReadScope: ScopeVCSRead, WriteScope: ScopeVCSWrite},

	// Fleet & Review Ledger tools (3 core tools)
	"fleet_inspect":  {ReadScope: ScopeFleetRead},
	toolFleetManage:  {ReadScope: ScopeFleetRead, WriteScope: ScopeFleetWrite},
	toolReviewLedger: {ReadScope: ScopeFleetRead, WriteScope: ScopeFleetWrite},

	// Remote SSH & Colab tools (6 core tools)
	"ssh_list_targets": {ReadScope: ScopeRemoteSSH},
	"ssh_run_task":     {ReadScope: ScopeRemoteSSH},
	"colab_list":       {ReadScope: ScopeRemoteColab},
	"colab_apply":      {ReadScope: ScopeRemoteColab},
	"colab_run_task":   {ReadScope: ScopeRemoteColab},
	"colab_release":    {ReadScope: ScopeRemoteColab},

	// Plugin lifecycle tool (/mcp/v1 exclusive)
	toolPluginManage: {ReadScope: ScopePluginsUse, WriteScope: ScopePluginsManage},

	// RFC-0017 Remote Config tools (13 tools)
	"agent_config_get":      {ReadScope: ScopeConfigRead},
	"agent_config_plan":     {ReadScope: ScopeConfigRead},
	toolAgentConfigApply:    {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	toolAgentConfigPreset:   {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	toolAgentConfigLimits:   {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	toolAgentConfigToggle:   {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	toolAgentConfigProfiles: {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	toolAgentConfigPermRule: {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	toolAgentGitAccount:     {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	toolAgentPermPolicy:     {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	toolAgentPluginManage:   {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},
	"agent_runner_manage":   {ReadScope: ScopeConfigWrite},
	toolAgentControl:        {ReadScope: ScopeConfigRead, WriteScope: ScopeConfigWrite},

	// Legacy deprecated aliases (3)
	"run_command": {ReadScope: ScopeLegacyExec},
	"ssh_exec":    {ReadScope: ScopeLegacyExec, ExtraScope: ScopeRemoteSSH},
	"colab_exec":  {ReadScope: ScopeLegacyExec, ExtraScope: ScopeRemoteColab},
}

// IsConfigToolName reports whether name is one of the 13 RFC-0017 agent_* config tools.
func IsConfigToolName(name string) bool {
	entry, ok := staticToolScopes[normalizeToolKey(name)]
	if !ok {
		return false
	}
	return entry.ReadScope == ScopeConfigRead || entry.ReadScope == ScopeConfigWrite || entry.WriteScope == ScopeConfigWrite
}

func normalizeToolKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func actionArg(args map[string]any) string {
	if args == nil {
		return ""
	}
	v, _ := args["action"].(string)
	return strings.ToLower(strings.TrimSpace(v))
}

func boolArgTrue(args map[string]any, key string) bool {
	if args == nil {
		return false
	}
	b, ok := args[key].(bool)
	return ok && b
}

func hasAnyMutationNoteArg(args map[string]any) bool {
	if len(args) == 0 {
		return false
	}
	for _, k := range []string{"append_finding", "append_findings", "goal", "plan", "checklist", "findings"} {
		v, exists := args[k]
		if !exists || v == nil {
			continue
		}
		if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
			continue
		}
		return true
	}
	return false
}

func isDualModeReadAction(toolKey string, args map[string]any) bool {
	act := actionArg(args)
	switch toolKey {
	case toolWorkspaceNotes:
		return (act == "" || act == actionGet) && !hasAnyMutationNoteArg(args)
	case toolSandboxManage:
		switch act {
		case actionStatus, actionList, "get_limits", "list_trash":
			return true
		default:
			return false
		}
	case toolGitHubActions:
		switch act {
		case "list_runs", "get_run", "get_job_logs":
			return true
		default:
			return false
		}
	case toolFleetManage:
		switch act {
		case "", actionList, actionGet, "sync_status":
			return true
		default:
			return false
		}
	case toolReviewLedger:
		switch act {
		case "", actionList, actionGet, "summary", "next_batch", "export":
			return true
		default:
			return false
		}
	case toolPluginManage:
		switch act {
		case "catalog", actionList:
			return true
		default:
			return false
		}
	case toolAgentConfigApply:
		return act == "list_proposals" || act == "get_proposal"
	case toolAgentGitAccount, toolAgentPluginManage, toolAgentConfigProfiles, toolAgentConfigPermRule:
		return act == actionList
	case toolAgentPermPolicy:
		return act == actionGet
	case toolAgentControl:
		return act == actionStatus
	case toolAgentConfigPreset:
		if act == actionList {
			return true
		}
		preset, _ := args["preset"].(string)
		if strings.TrimSpace(preset) == "" {
			return true
		}
		if args == nil {
			return true
		}
		raw, exists := args["dry_run"]
		if !exists || raw == nil {
			return true
		}
		b, ok := raw.(bool)
		return ok && b
	case toolAgentConfigLimits, toolAgentConfigToggle:
		return boolArgTrue(args, "dry_run")
	default:
		return false
	}
}

// IsDualModeReadCall reports whether invoking toolName with args executes a read-only
// branch of a dual-mode tool (requiring only its ReadScope instead of WriteScope).
func IsDualModeReadCall(toolName string, args map[string]any) bool {
	key := normalizeToolKey(toolName)
	entry, ok := staticToolScopes[key]
	if !ok || entry.WriteScope == "" {
		return false
	}
	return isDualModeReadAction(key, args)
}

// RequiredScopesForToolCall returns the atomic scope(s) required to invoke toolName with args.
// Returns (nil, false) for unmapped tools so callers fail closed.
func RequiredScopesForToolCall(toolName string, args map[string]any, isFederated bool) ([]string, bool) {
	key := normalizeToolKey(toolName)
	if key == "" {
		return nil, false
	}
	if strings.HasPrefix(key, "ext_") || isFederated {
		return []string{ScopePluginsUse}, true
	}
	entry, ok := staticToolScopes[key]
	if !ok {
		return nil, false
	}
	if entry.WriteScope != "" {
		if isDualModeReadAction(key, args) {
			return []string{entry.ReadScope}, true
		}
		return []string{entry.WriteScope}, true
	}
	if entry.ExtraScope != "" {
		return []string{entry.ReadScope, entry.ExtraScope}, true
	}
	return []string{entry.ReadScope}, true
}

// RequiredScopesForToolListing returns the minimum atomic scope(s) required to advertise
// toolName in tools/list.
func RequiredScopesForToolListing(toolName string, isFederated bool) ([]string, bool) {
	key := normalizeToolKey(toolName)
	if key == "" {
		return nil, false
	}
	if strings.HasPrefix(key, "ext_") || isFederated {
		return []string{ScopePluginsUse}, true
	}
	entry, ok := staticToolScopes[key]
	if !ok {
		return nil, false
	}
	if entry.ExtraScope != "" {
		return []string{entry.ReadScope, entry.ExtraScope}, true
	}
	return []string{entry.ReadScope}, true
}

// IsMappedStaticTool reports whether toolName has an explicit static mapping.
func IsMappedStaticTool(toolName string) bool {
	_, ok := staticToolScopes[normalizeToolKey(toolName)]
	return ok
}
