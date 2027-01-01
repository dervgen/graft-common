package toolspec

import "github.com/dervgen/graft-common/workspace"

type defaultCatalogProps struct {
	wsProp        map[string]any
	workdirIDProp map[string]any
	repoAliasProp map[string]any
	roDepsProp    map[string]any
	waitProp      map[string]any
	timeoutProp   map[string]any
	switchProp    map[string]any
}

func newDefaultCatalogProps() defaultCatalogProps {
	return defaultCatalogProps{
		wsProp: map[string]any{
			"type":        "string",
			"description": "Opaque workspace / worktree identifier (e.g. wt_pr98).",
		},
		workdirIDProp: map[string]any{
			"type":        "string",
			"description": "Optional RFC-0026 workdir identifier (wd_<12hex>) when targeting a worktree inside a multi-repo workdir.",
		},
		repoAliasProp: map[string]any{
			"type":        "string",
			"description": "Optional repository mount alias inside workdir_id (e.g. 'graft-common').",
		},
		roDepsProp: map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "Optional read-only sibling workspace/baseline IDs (max 4, '<ws_id>' or '<ws_id>:<mount_name>') mounted under /workspace/<name> alongside the writable target workspace under /workspace/<target_repo>.",
		},
		waitProp:    map[string]any{"type": "integer", "description": "Max seconds to wait synchronously before returning running + task_id (0..300; prefer 180..300 to minimize polling prompts)."},
		timeoutProp: map[string]any{"type": "integer", "description": "Execution timeout ceiling (default 60, max 300)."},
		switchProp:  map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
	}
}

func safeExecToolAnnotations(title string) ToolAnnotations {
	return ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    boolPtr(false),
		DestructiveHint: boolPtr(false),
		IdempotentHint:  boolPtr(true),
		OpenWorldHint:   boolPtr(false),
	}
}

// DefaultCatalog returns the 29 orthogonal core MCP tools (replacing generic run_command with semantic dev actions,
// adding RFC-0026 workdir/worktree lifecycle management, unified sandbox maintenance, RFC-0027 git_manage/package_publish, and RFC-0030 list_actions/run_action):
// list_workspaces, fork_workspace, create_workdir, add_worktree, remove_worktree, delete_workdir, prune_workdirs, sandbox_manage,
// workspace_context, list_files, read_file, search_text, inspect_file, git_inspect, edit_file, workspace_notes,
// run_tests, run_check, format_code, build_project, run_recipe, manage_deps, run_custom, task_status, task_cancel,
// git_manage, package_publish, list_actions, run_action.
func DefaultCatalog() []ToolSpec {
	p := newDefaultCatalogProps()
	wsProp := p.wsProp
	workdirIDProp := p.workdirIDProp
	repoAliasProp := p.repoAliasProp
	readOnlyAnn := readOnlyToolAnnotations
	destructiveAnn := destructiveToolAnnotations

	specs := []ToolSpec{
		{
			Name:         "list_workspaces",
			Description:  "List active baseline workspaces, host bare mirrors, enabled server capabilities, and optional read-only sandbox status/limits (call this before fork_workspace; default hides other sessions' worktrees to avoid cross-branch noise — pass all=true for a zero-popup read-only view of all active session workspaces and workdirs).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("List Workspaces"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"all":                    map[string]any{"type": "boolean", "description": "When true, include all active session workspaces and multi-repo workdirs across conversations (zero-popup read-only equivalent of --all; keep false in normal new chats to avoid cross-branch noise)."},
					"repo":                   map[string]any{"type": "string", "description": "Optional case-insensitive repository name substring filter applied to session_workspaces when all=true."},
					"limit":                  map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Optional maximum number of session_workspaces returned when all=true (default 50, max 200; sorted most recently used first)."},
					"include_workdirs":       map[string]any{"type": "boolean", "description": "When true, include active multi-repo workdirs owned by the current session (automatically included for all active workdirs when all=true)."},
					"include_sandbox_status": map[string]any{"type": "boolean", "description": "When true, include read-only sandbox capacity, disk usage, and GC health (zero-prompt alternative to sandbox_manage action='status')."},
					"include_limits":         map[string]any{"type": "boolean", "description": "When true, include read-only live workspace limits and auto-GC settings (zero-prompt alternative to sandbox_manage action='get_limits')."},
				},
			},
		},
		{
			Name:         "fork_workspace",
			Description:  "Fork an isolated conversation-scoped session workspace from a baseline workspace_id or mirror listed by list_workspaces (do not guess repo names). Offline by default (fetch=false): when ref is omitted, resolves the local remote-aligned default branch (origin/HEAD -> origin/main -> origin/master) instead of inheriting a temporary local checkout HEAD (pass ref='HEAD' to use the source checkout HEAD explicitly, or fetch=true to sync upstream first).",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Fork Workspace",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(false),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"source_workspace_id": map[string]any{"type": "string", "description": "Optional baseline or source workspace_id to fork from (inherits source mode ceiling and baseline overlay)."},
					"repo":                map[string]any{"type": "string", "description": "Repository name or owner/repo slug in host mirror when source_workspace_id is omitted (e.g. 'demo' or 'owner/repo')."},
					"ref":                 map[string]any{"type": "string", "description": "Optional explicit git branch, tag, or commit ref (e.g. 'HEAD' to force source checkout HEAD; omit to use the local remote-aligned default branch without network access)."},
					"purpose":             map[string]any{"type": "string", "description": "Concise task label derived from the conversation context (e.g. 'fix-oauth-redirect')."},
					"mode":                map[string]any{"type": "string", "enum": []string{"read", "write", "exec"}, "description": "Requested workspace mode (cannot exceed source workspace or token ceiling)."},
					"ro_deps":             map[string]any{"type": "array", "description": "Optional read-only companion workspaces ('<workspace_id>' or '<workspace_id>:<mount_name>') mounted under /workspace/<name> in local sandbox exec tools (run_tests, run_check, format_code, build_project, run_recipe, manage_deps, run_custom) alongside /workspace/<repo>.", "items": map[string]any{"type": "string"}},
					"fetch":               map[string]any{"type": "boolean", "description": "Default false (zero network). When true, fetch the latest upstream commits from GitHub before creating the session workspace (requires a configured repository URL / GitHub key)."},
					"force_new":           map[string]any{"type": "boolean", "description": "Force creating a new session workspace even if the active MCP session already bound one."},
				},
				"required": []string{"purpose"},
			},
		},
		{
			Name:         "create_workdir",
			Description:  "Create an isolated multi-repo session workdir inside the sandbox with optional read-only sibling mounts and initial writable worktrees. Offline by default (fetch=false): worktrees without explicit ref/sha resolve from the local remote-aligned default branch (origin/HEAD -> origin/main -> origin/master) rather than inheriting a temporary local HEAD.",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Create Workdir",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(false),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"purpose":   map[string]any{"type": "string", "description": "Concise task label for this workdir (e.g. 'plan0028-multi-repo')."},
					"mode":      map[string]any{"type": "string", "enum": []string{"read", "write", "exec"}, "description": "Requested workdir permission mode ceiling (cannot exceed source/token ceiling)."},
					"ttl":       map[string]any{"type": "string", "description": "Optional workdir TTL duration (e.g. '12h', '24h')."},
					"ro_mounts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional read-only companion baselines ('<workspace_id>' or '<workspace_id>:<alias>') mounted under /workspace/<alias>."},
					"worktrees": map[string]any{
						"type":        "array",
						"description": "Optional initial writable worktrees to materialize inside the new workdir.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"source_workspace_id": map[string]any{"type": "string", "description": "Baseline workspace_id to derive the worktree from."},
								"repo":                map[string]any{"type": "string", "description": "Repository name or owner/repo slug when source_workspace_id is omitted."},
								"ref":                 map[string]any{"type": "string", "description": "Optional explicit git branch, tag, or commit ref (pass 'HEAD' to force source checkout HEAD; omit for local remote-aligned default branch)."},
								"alias":               map[string]any{"type": "string", "description": "Optional mount alias under /workspace/<alias>."},
								"branch":              map[string]any{"type": "string", "description": "Optional feature branch name for the new worktree."},
								"storage_backend":     map[string]any{"type": "string", "enum": []string{"auto", "git_worktree", "reflink_shared", "bwrap_overlay", "shared_clone"}, "description": "Optional storage isolation backend (default 'auto')."},
								"fetch":               map[string]any{"type": "boolean", "description": "Default false (zero network). When true, fetch upstream commits before creating the worktree."},
							},
						},
					},
					"force_new": map[string]any{"type": "boolean", "description": "Force creating a new workdir even if the session already bound one."},
				},
				"required": []string{"purpose"},
			},
		},
		{
			Name:         "add_worktree",
			Description:  "Add a writable repository worktree inside an existing workdir (automatically upgrading any read-only mount with the same alias). Offline by default (fetch=false): when ref/sha is omitted, starts from the local remote-aligned default branch (origin/HEAD -> origin/main -> origin/master) instead of a temporary local checkout HEAD.",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Add Worktree",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(false),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workdir_id":          map[string]any{"type": "string", "description": "Target workdir identifier (wd_<12hex>)."},
					"source_workspace_id": map[string]any{"type": "string", "description": "Baseline workspace_id to derive the worktree from."},
					"repo":                map[string]any{"type": "string", "description": "Repository name or owner/repo slug when source_workspace_id is omitted."},
					"ref":                 map[string]any{"type": "string", "description": "Optional explicit git branch, tag, or commit ref (pass 'HEAD' to force source checkout HEAD; omit for local remote-aligned default branch)."},
					"alias":               map[string]any{"type": "string", "description": "Optional mount alias under /workspace/<alias>."},
					"branch":              map[string]any{"type": "string", "description": "Optional feature branch name for the new worktree."},
					"storage_backend":     map[string]any{"type": "string", "enum": []string{"auto", "git_worktree", "reflink_shared", "bwrap_overlay", "shared_clone"}, "description": "Optional storage isolation backend (default 'auto')."},
					"fetch":               map[string]any{"type": "boolean", "description": "Default false (zero network). When true, fetch upstream commits before creating the worktree."},
				},
				"required": []string{"workdir_id"},
			},
		},
		{
			Name:         "remove_worktree",
			Description:  "Safely remove a single writable worktree from a workdir (refuses dirty or busy worktrees unless force=true).",
			RequiredMode: workspace.ModeWrite,
			Annotations:  destructiveAnn("Remove Worktree"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workdir_id":    map[string]any{"type": "string", "description": "Target workdir identifier (wd_<12hex>)."},
					"repo":          map[string]any{"type": "string", "description": "Mount alias or worktree_id (wt_<12hex>) to remove."},
					"force":         map[string]any{"type": "boolean", "description": "Force removal even if the worktree has uncommitted changes."},
					"delete_branch": map[string]any{"type": "boolean", "description": "When true, also delete the local feature branch associated with the worktree."},
				},
				"required": []string{"workdir_id", "repo"},
			},
		},
		{
			Name:         "delete_workdir",
			Description:  "Delete an entire workdir and all of its attached worktrees inside the sandbox (refuses dirty or busy worktrees unless force=true).",
			RequiredMode: workspace.ModeWrite,
			Annotations:  destructiveAnn("Delete Workdir"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workdir_id":      map[string]any{"type": "string", "description": "Target workdir identifier (wd_<12hex>) to delete."},
					"force":           map[string]any{"type": "boolean", "description": "Force deletion even if any worktree has uncommitted changes."},
					"delete_branches": map[string]any{"type": "boolean", "description": "When true, also delete local feature branches for removed worktrees."},
				},
				"required": []string{"workdir_id"},
			},
		},
		{
			Name:         "prune_workdirs",
			Description:  "Reclaim expired, merged, or orphaned workdirs and worktree directories inside the sandbox.",
			RequiredMode: workspace.ModeWrite,
			Annotations:  destructiveAnn("Prune Workdirs"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"expired_only": map[string]any{"type": "boolean", "description": "When true, only prune workdirs whose TTL has elapsed (default true)."},
					"merged_only":  map[string]any{"type": "boolean", "description": "When true, also prune clean workdirs whose linked PRs are merged."},
					"dry_run":      map[string]any{"type": "boolean", "description": "When true, report candidates and reclaimable bytes without deleting anything."},
				},
			},
		},
		{
			Name:         "sandbox_manage",
			Description:  "Unified sandbox & workspace maintenance: reclaim expired/merged/idle/orphaned workspaces & workdirs (cleanup/delete/gc_now), pin/unpin or extend TTL (pin/unpin/extend_ttl), update live workspace limits & auto-GC policy (set_limits), manage archived dirty patches (list_trash/purge_trash), or inspect status/list/get_limits (prefer read-only list_workspaces with include_sandbox_status/include_limits to avoid unnecessary confirmation prompts).",
			RequiredMode: workspace.ModeRead,
			Annotations:  destructiveAnn("Manage Sandbox & Workspaces"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"status", "list", "cleanup", "delete", "pin", "unpin", "extend_ttl", "gc_now", "get_limits", "set_limits", "list_trash", "purge_trash"},
						"description": "Maintenance action. Read-only: status, list, get_limits, list_trash. Mutating (requires write mode): cleanup, delete, pin, unpin, extend_ttl, gc_now, set_limits, purge_trash.",
					},
					"kind":                     map[string]any{"type": "string", "enum": []string{"all", "session", "baseline"}, "description": "Workspace kind filter for action='list' (default 'all')."},
					"state":                    map[string]any{"type": "string", "enum": []string{"all", "active", "expired", "merged", "idle"}, "description": "Workspace lifecycle state filter for action='list' (default 'all')."},
					"repo":                     map[string]any{"type": "string", "description": "Optional repository name substring filter for action='list' or 'cleanup'."},
					"include_dirty":            map[string]any{"type": "boolean", "description": "When true in action='list', probe git dirty/unpushed status for listed session workspaces."},
					"include_workdirs":         map[string]any{"type": "boolean", "description": "When true in action='list', include RFC-0026 multi-repo workdirs (default true)."},
					"include_disk":             map[string]any{"type": "boolean", "description": "When true in action='list', measure per-workspace disk bytes."},
					"offset":                   map[string]any{"type": "integer", "description": "Zero-based pagination offset for action='list' (default 0)."},
					"limit":                    map[string]any{"type": "integer", "description": "Maximum workspaces returned per page in action='list' (default 50, max 200)."},
					"scope":                    map[string]any{"type": "string", "enum": []string{"auto", "expired", "merged", "idle", "clean", "orphans", "duplicates", "all"}, "description": "Reclamation scope for action='cleanup' (default 'auto': expired + merged + idle + orphans + duplicate baselines + old trash/snapshots)."},
					"workspace_id":             map[string]any{"type": "string", "description": "Target workspace_id (ws_*) for delete, pin, unpin, or extend_ttl."},
					"workspace_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit list of workspace_ids (ws_*) or workdir_ids (wd_*) for cleanup/delete."},
					"workdir_id":               workdirIDProp,
					"force":                    map[string]any{"type": "boolean", "description": "Force cleanup/delete even if a session workspace has uncommitted changes (never overrides running tasks or immutable baselines)."},
					"delete_branches":          map[string]any{"type": "boolean", "description": "When true (default), also remove local feature branches associated with deleted worktrees."},
					"check_remote_pr":          map[string]any{"type": "boolean", "description": "When true in cleanup/gc_now, query GitHub/GitLab API for open PRs on session workspaces to reclaim externally merged PRs."},
					"dry_run":                  map[string]any{"type": "boolean", "description": "Preview candidates, reclaimed bytes, or limit changes without mutating state."},
					"ttl":                      map[string]any{"type": "string", "description": "Duration string for action='extend_ttl' (e.g. '24h', '72h')."},
					"ttl_hours":                map[string]any{"type": "integer", "minimum": 1, "maximum": 720, "description": "Hours from now for action='extend_ttl' (1..720)."},
					"max_workspaces":           map[string]any{"type": "integer", "minimum": 1, "maximum": 512, "description": "Maximum active workspaces allowed on this agent for action='set_limits' (default 128, range 1..512)."},
					"max_workdirs":             map[string]any{"type": "integer", "minimum": 1, "maximum": 512, "description": "Maximum active RFC-0026 workdirs allowed on this agent for action='set_limits' (default 128, range 1..512)."},
					"workspace_ttl_hours":      map[string]any{"type": "integer", "minimum": 1, "maximum": 720, "description": "Default TTL in hours for newly forked/cloned session workspaces for action='set_limits' (default 24)."},
					"workspace_idle_ttl_hours": map[string]any{"type": "integer", "minimum": 1, "maximum": 720, "description": "Idle inactivity threshold in hours before auto-GC reclaims clean session workspaces (default 12)."},
					"auto_gc_interval_minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": 1440, "description": "Scheduled background auto-GC interval in minutes (default 10)."},
					"auto_cleanup_merged_pr":   map[string]any{"type": "boolean", "description": "Automatically clean up clean session workspaces and worktrees after their PR/branch is merged (default true)."},
				},
				"required": []string{"action"},
			},
		},
		{
			Name:         "workspace_context",
			Description:  "Discover repo guidelines (AGENTS.md, GEMINI.md, .agents/rules), progressive skill index (.agents/skills), toolchain hints, runnable recipes (just/make/package.json scripts), custom_commands, active command_profiles, persisted workspace_notes, and optional repo_map.",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Workspace Context"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"path":         map[string]any{"type": "string", "description": "Optional relative directory/file path to collect ancestor rules from (default '.')."},
					"include": map[string]any{
						"type":        "array",
						"description": "Sections to include (default: rules, skills, toolchain, notes; pass 'repo_map' for compact directory & symbol summary).",
						"items": map[string]any{
							"type": "string",
							"enum": []string{"rules", "skills", "toolchain", "notes", "repo_map"},
						},
					},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "list_files",
			Description:  "List files or directories in entries[] inside a workspace (respects .gitignore and skips build caches/secrets, capped at 500 entries per page; supports offset/has_more/next_offset pagination).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("List Files"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":    wsProp,
					"path":            map[string]any{"type": "string", "description": "Relative directory path (default '.')."},
					"glob":            map[string]any{"type": "string", "description": "Optional filename or path glob filter."},
					"max_entries":     map[string]any{"type": "integer", "description": "Maximum entries to return (default 200, max 500)."},
					"offset":          map[string]any{"type": "integer", "description": "Zero-based pagination offset (default 0; pass next_offset when has_more=true)."},
					"max_depth":       map[string]any{"type": "integer", "description": "Optional directory depth limit relative to path (e.g. 1 for direct children only)."},
					"entry_type":      map[string]any{"type": "string", "enum": []string{"files", "dirs", "all"}, "description": "Entries to return: files (default), dirs, or all."},
					"include_ignored": map[string]any{"type": "boolean", "description": "Include gitignored or build-cache paths when true (secrets/.git remain blocked)."},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "read_file",
			Description:  "Read line ranges, structural symbol outline, fair-budget batch slices (files), or multimodal images (mode='image') from a workspace via os.OpenRoot (capped at 500 lines / 48 KiB text or 2 MiB image; reports has_more when additional lines remain).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Read File"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"path":         map[string]any{"type": "string", "description": "Workspace-relative file path (required unless files is provided)."},
					"mode":         map[string]any{"type": "string", "enum": []string{"lines", "outline", "image"}, "description": "Read mode: lines (default), outline (Go AST / heuristic), or image (PNG/JPEG/GIF/WebP <= 2 MiB)."},
					"start_line":   map[string]any{"type": "integer", "description": "1-based start line (default 1)."},
					"end_line":     map[string]any{"type": "integer", "description": "1-based inclusive end line (default start_line + 249)."},
					"ranges": map[string]any{
						"type":        "array",
						"description": "Optional multi-range slice requests (up to 6 segments sharing the 500-line / 48 KiB budget).",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"start_line": map[string]any{"type": "integer"},
								"end_line":   map[string]any{"type": "integer"},
							},
							"required": []string{"start_line", "end_line"},
						},
					},
					"files": map[string]any{
						"type":        "array",
						"description": "Optional batch read of 1..6 files sharing a unified 500-line / 48 KiB budget with fair per-file allocation (mutually exclusive with path).",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"path":       map[string]any{"type": "string", "description": "Workspace-relative file path."},
								"mode":       map[string]any{"type": "string", "enum": []string{"lines", "outline"}, "description": "Per-file read mode: lines (default) or outline."},
								"start_line": map[string]any{"type": "integer", "description": "1-based start line (default 1)."},
								"end_line":   map[string]any{"type": "integer", "description": "1-based inclusive end line."},
							},
							"required": []string{"path"},
						},
					},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "search_text",
			Description:  "Search code and docs inside a workspace (uses ripgrep when available, Go sandbox fallback otherwise; excludes secrets, max 100 results).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Search Text"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":     wsProp,
					"query":            map[string]any{"type": "string", "description": "Literal or regex search query."},
					"path":             map[string]any{"type": "string", "description": "Optional workspace-relative subdirectory to search (default '.')."},
					"glob":             map[string]any{"type": "string", "description": "Optional file glob filter."},
					"exclude_globs":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional file/path globs to exclude (e.g. ['docs/archive/**', '**/pnpm-lock.yaml'])."},
					"is_regex":         map[string]any{"type": "boolean", "description": "Treat query as regular expression when true."},
					"case_insensitive": map[string]any{"type": "boolean", "description": "Perform case-insensitive matching when true."},
					"context_lines":    map[string]any{"type": "integer", "description": "Lines of before/after context to attach per match (0..5)."},
					"mode":             map[string]any{"type": "string", "enum": []string{"matches", "files_only", "count"}, "description": "Output mode: matches (default), files_only, or per-file count."},
					"max_matches":      map[string]any{"type": "integer", "description": "Maximum items to return (default 50, max 100)."},
				},
				"required": []string{"workspace_id", "query"},
			},
		},
		{
			Name:         "inspect_file",
			Description:  "Pure-Go read-only file metadata and structural inspection inside a workspace via os.OpenRoot (stat, wc, sha256, diff_files, json_query, yaml_query; replaces core-safe subprocess utilities with zero shell overhead).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Inspect File"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id":  wsProp,
					"action":        map[string]any{"type": "string", "enum": []string{"stat", "wc", "sha256", "diff_files", "json_query", "yaml_query"}, "description": "Inspection action: stat, wc, sha256, diff_files, json_query, or yaml_query."},
					"path":          map[string]any{"type": "string", "description": "Workspace-relative file path."},
					"compare_path":  map[string]any{"type": "string", "description": "Second workspace-relative file path (required for action='diff_files')."},
					"query":         map[string]any{"type": "string", "description": "Dot/index path query for json_query or yaml_query (e.g. 'scripts.test' or 'items[0].name'; omit for top-level keys/summary)."},
					"context_lines": map[string]any{"type": "integer", "description": "Unified diff context lines for diff_files (0..10, default 3)."},
				},
				"required": []string{"workspace_id", "action", "path"},
			},
		},
		{
			Name:         "git_inspect",
			Description:  "Inspect workspace git state (status, conflicts, diff_stat, diff, log, show, blame, branch_list, or stash_list; supports safe base_ref/head_ref ranges and 48 KiB diff pagination; zero-prompt read-only alternative to git_manage branch_list/stash_list).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyAnn("Inspect Git"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"status", "conflicts", "diff_stat", "diff", "log", "show", "blame", "branch_list", "stash_list"},
						"description": "Inspection action: status, conflicts, diff_stat, diff, log, show, blame, branch_list, or stash_list.",
					},
					"base_ref":      map[string]any{"type": "string", "description": "Optional single commit, branch, or ref (e.g. main, HEAD~1, or refs/graft/sync-base)."},
					"head_ref":      map[string]any{"type": "string", "description": "Optional second commit/ref paired with base_ref to compare base_ref...head_ref (or ..)."},
					"diff_mode":     map[string]any{"type": "string", "enum": []string{"three_dot", "two_dot"}, "description": "Comparison operator when both base_ref and head_ref are supplied (default three_dot)."},
					"path":          map[string]any{"type": "string", "description": "Optional workspace-relative path filter (required for blame)."},
					"limit":         map[string]any{"type": "integer", "description": "Maximum log entries (default 20, max 100)."},
					"start_line":    map[string]any{"type": "integer", "description": "1-based start line for blame (default 1)."},
					"end_line":      map[string]any{"type": "integer", "description": "1-based inclusive end line for blame (max 200 lines per call)."},
					"offset":        map[string]any{"type": "integer", "description": "Byte offset for diff/show pagination (default 0)."},
					"max_bytes":     map[string]any{"type": "integer", "description": "Maximum bytes per diff/show page (default and max 49152)."},
					"context_lines": map[string]any{"type": "integer", "description": "Unified diff context lines (-U, 0..20, default 3)."},
				},
				"required": []string{"workspace_id", "action"},
			},
		},
		{
			Name:         "edit_file",
			Description:  "Apply exact unique text replacements, create, delete, rename, or transactionally batch-edit up to 8 files inside a writable workspace (returns bounded auto_diff and read-only lint_hints).",
			RequiredMode: workspace.ModeWrite,
			Annotations:  destructiveAnn("Edit File"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"path":         map[string]any{"type": "string", "description": "Workspace-relative file path (required unless batch_edits is provided)."},
					"edits": map[string]any{
						"type":        "array",
						"description": "Ordered list of exact single-match replacements.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"old_text": map[string]any{"type": "string", "description": "Exact unique target text to replace."},
								"new_text": map[string]any{"type": "string", "description": "Replacement text."},
							},
							"required": []string{"old_text", "new_text"},
						},
					},
					"create_content": map[string]any{"type": "string", "description": "Full content to write when creating a new file."},
					"delete":         map[string]any{"type": "boolean", "description": "When true, safely delete the regular file at path (cannot combine with edits, create_content, or rename_to)."},
					"rename_to":      map[string]any{"type": "string", "description": "Workspace-relative destination path to move/rename the regular file at path."},
					"batch_edits": map[string]any{
						"type":        "array",
						"description": "Transactional multi-file edit batch (1..8 items, validated in full before applying; mutually exclusive with top-level path/edits/create_content/delete/rename_to).",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"path": map[string]any{"type": "string", "description": "Workspace-relative file path."},
								"edits": map[string]any{
									"type": "array",
									"items": map[string]any{
										"type": "object",
										"properties": map[string]any{
											"old_text": map[string]any{"type": "string"},
											"new_text": map[string]any{"type": "string"},
										},
										"required": []string{"old_text", "new_text"},
									},
								},
								"create_content": map[string]any{"type": "string"},
								"delete":         map[string]any{"type": "boolean"},
								"rename_to":      map[string]any{"type": "string"},
							},
							"required": []string{"path"},
						},
					},
					"lint_hints":       map[string]any{"type": "boolean", "description": "Attach fast read-only Go/JSON lint_hints after editing (default true)."},
					"include_diff":     map[string]any{"type": "boolean", "description": "Include bounded unified auto_diff in the response (default true; pass false when creating large files to save context tokens)."},
					"verify":           map[string]any{"type": "boolean", "description": "When true in exec workspaces, also run fast read-only sandboxed linter checks (e.g. ruff for Python)."},
					"workdir_id":       workdirIDProp,
					"repo":             repoAliasProp,
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id"},
			},
		},
	}
	specs = append(specs, defaultDevCatalog(p)...)
	return attachOutputSchemas(specs)
}
