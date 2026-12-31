package toolspec

import "github.com/dervgen/graft-common/workspace"

// FleetCatalog returns the 3 orthogonal cross-repo review tools (RFC-0009):
// fleet_manage, fleet_inspect, and review_ledger.
func FleetCatalog() []ToolSpec {
	return []ToolSpec{
		{
			Name:         "fleet_manage",
			Description:  "Mutate repo-agnostic repository fleets (upsert, delete, import_manifest from JSON/YAML/Markdown-YAML, sync baseline mirrors; for read-only list/get/sync_status prefer zero-prompt fleet_inspect). Does not rebind the active session workspace.",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Manage Repo Fleets",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"list", "get", "upsert", "delete", "import_manifest", "sync", "sync_status"},
						"description": "Fleet action (default 'list'). Mutating actions (upsert, delete, import_manifest, sync) require write mode; sync also requires GitHub read capability.",
					},
					"fleet_id":         map[string]any{"type": "string", "description": "Fleet identifier matching ^[a-z0-9][a-z0-9_-]{1,31}$."},
					"name":             map[string]any{"type": "string", "description": "Human-readable fleet display name."},
					"description":      map[string]any{"type": "string", "description": "Optional fleet description."},
					"source_org":       map[string]any{"type": "string", "description": "Optional GitHub org name for auto-populating repositories."},
					"source_query":     map[string]any{"type": "string", "description": "Optional substring filter when listing org repositories."},
					"include_archived": map[string]any{"type": "boolean", "description": "Include archived repos during org resolution or manifest import (default false)."},
					"include_planned":  map[string]any{"type": "boolean", "description": "Include status=planned entries during manifest import (default false)."},
					"exclude_repos":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Repo names or owner/repo slugs excluded from org sync."},
					"default_ref":      map[string]any{"type": "string", "description": "Optional default git branch/tag/commit for fleet repos."},
					"repos": map[string]any{
						"type":        "array",
						"description": "For upsert: repo strings ('owner/repo' or HTTPS URL) or objects ({repo, repo_url, ref, layer, category, status, tags}). For sync: optional subset filter.",
						"items":       map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "object"}}},
					},
					"resolve_org":         map[string]any{"type": "boolean", "description": "When true on upsert with source_org and empty repos, resolve repos via github_list_repos."},
					"source_workspace_id": map[string]any{"type": "string", "description": "For import_manifest: workspace_id containing the manifest file."},
					"path":                map[string]any{"type": "string", "description": "For import_manifest: workspace-relative JSON/YAML/Markdown manifest path (<= 256 KiB)."},
					"manifest_content":    map[string]any{"type": "string", "description": "For import_manifest: inline JSON/YAML/Markdown manifest content (mutually exclusive with path)."},
					"default_owner":       map[string]any{"type": "string", "description": "Optional fallback GitHub owner when manifest entries only specify bare repo names."},
					"sync_id":             map[string]any{"type": "string", "description": "Optional sync job ID for action='sync_status'."},
					"ref":                 map[string]any{"type": "string", "description": "Optional git ref override for action='sync'."},
					"key_id":              map[string]any{"type": "string", "description": "Optional host GitHub keyring key_id for org listing or sync."},
					"refresh_org":         map[string]any{"type": "boolean", "description": "Refresh fleet repo list from source_org before syncing."},
					"ttl":                 map[string]any{"type": "string", "description": "Optional baseline TTL duration for action='sync' (default 720h)."},
					"wait_seconds":        map[string]any{"type": "integer", "description": "Seconds to wait for sync completion before returning live status (0..60, default 10)."},
				},
			},
		},
		{
			Name:         "fleet_inspect",
			Description:  "Read-only cross-repo fleet and review-ledger inspection (overview, search, read_batch up to 6 slices, diff_since, plus zero-prompt fleet_list, fleet_get, sync_status, review_list, review_get, review_summary, review_next_batch, and review_export). Never mutates workspaces or triggers write confirmation prompts.",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyToolAnnotations("Inspect Repo Fleet"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"overview", "search", "read_batch", "diff_since", "fleet_list", "fleet_get", "sync_status", "review_list", "review_get", "review_summary", "review_next_batch", "review_export"},
						"description": "Read-only inspection action (default 'overview'). Prefer fleet_list/fleet_get/sync_status over fleet_manage reads, and review_list/review_get/review_summary/review_next_batch/review_export over review_ledger reads.",
					},
					"fleet_id":         map[string]any{"type": "string", "description": "Optional target fleet_id (required for fleet_get; optional for overview/search/sync_status)."},
					"sync_id":          map[string]any{"type": "string", "description": "Optional sync job ID for action='sync_status'."},
					"workspace_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit list of baseline/workspace IDs (max 64)."},
					"repos":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional repo name filter within the target set."},
					"repo":             map[string]any{"type": "string", "description": "Optional repository filter for action='review_get'."},
					"tags":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional fleet tag filter."},
					"tag":              map[string]any{"type": "string", "description": "Optional tag filter for action='review_next_batch'."},
					"review_id":        map[string]any{"type": "string", "description": "Review campaign ID for review_get/review_summary/review_next_batch/review_export or to overlay status/drift on overview/diff_since."},
					"status":           map[string]any{"type": "string", "description": "Optional status filter for action='review_get'."},
					"severity":         map[string]any{"type": "string", "enum": []string{"P0", "P1", "P2", "P3"}, "description": "Optional severity filter for action='review_get'."},
					"batch_size":       map[string]any{"type": "integer", "description": "Repos returned by action='review_next_batch' (default 5, max 10)."},
					"max_bytes":        map[string]any{"type": "integer", "description": "Maximum bytes per page for action='review_export' (default and max 49152)."},
					"since_shas":       map[string]any{"type": "object", "description": "Optional map of repo or workspace_id -> base SHA for action='diff_since'."},
					"offset":           map[string]any{"type": "integer", "description": "Pagination offset for overview/diff_since/review_export (default 0)."},
					"limit":            map[string]any{"type": "integer", "description": "Maximum repos per overview/diff_since page (default 20, max 50)."},
					"query":            map[string]any{"type": "string", "description": "Search literal or regex query for action='search'."},
					"glob":             map[string]any{"type": "string", "description": "Optional filename/path glob filter for action='search'."},
					"exclude_globs":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional filename/path globs to exclude for action='search' (e.g. ['docs/archive/**', '**/pnpm-lock.yaml'])."},
					"is_regex":         map[string]any{"type": "boolean", "description": "Treat query as regex for action='search'."},
					"case_insensitive": map[string]any{"type": "boolean", "description": "Case-insensitive matching for action='search'."},
					"context_lines":    map[string]any{"type": "integer", "description": "Before/after lines per match (0..3) for action='search'."},
					"mode":             map[string]any{"type": "string", "enum": []string{"matches", "files_only", "count"}, "description": "Output mode for action='search' (default 'matches')."},
					"per_repo_limit":   map[string]any{"type": "integer", "description": "Max hits per repo in action='search' (default 5, max 20) for cross-repo fairness."},
					"max_matches":      map[string]any{"type": "integer", "description": "Max total hits returned in action='search' (default 50, max 100)."},
					"files": map[string]any{
						"type":        "array",
						"description": "For action='read_batch': 1..6 cross-repo slices sharing a 500-line / 48 KiB budget.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"workspace_id": map[string]any{"type": "string"},
								"path":         map[string]any{"type": "string"},
								"mode":         map[string]any{"type": "string", "enum": []string{"lines", "outline"}},
								"start_line":   map[string]any{"type": "integer"},
								"end_line":     map[string]any{"type": "integer"},
							},
							"required": []string{"workspace_id", "path"},
						},
					},
				},
			},
		},
		{
			Name:         "review_ledger",
			Description:  "Persistent cross-conversation, cross-repo audit campaign ledger stored outside git trees. Prefer action='batch_record' to atomically persist multiple findings (up to 50), repo_updates (up to 20), and delete_finding_ids in ONE call instead of fanning out parallel upsert_finding/update_repo calls. For zero-prompt read-only queries (list/get/summary/next_batch/export), prefer fleet_inspect(action='review_*').",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Cross-Repo Review Ledger",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(false),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"list", "create", "get", "summary", "next_batch", "update_repo", "upsert_finding", "delete_finding", "batch_record", "export"},
						"description": "Ledger action (default 'list'). Prefer action='batch_record' for multi-finding/multi-repo writes in one call, and prefer read-only fleet_inspect(action='review_*') for list/get/summary/next_batch/export.",
					},
					"review_id":      map[string]any{"type": "string", "description": "Review campaign identifier matching ^[a-z0-9][a-z0-9_-]{1,31}$."},
					"title":          map[string]any{"type": "string", "description": "Campaign title or finding title depending on action."},
					"goal":           map[string]any{"type": "string", "description": "Optional campaign objective/scope."},
					"fleet_id":       map[string]any{"type": "string", "description": "Optional fleet_id to populate repos on action='create'."},
					"repos":          map[string]any{"type": "array", "items": map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "object"}}}, "description": "Optional explicit repository entries on action='create' (also accepted as alias for repo_updates on action='batch_record')."},
					"repo":           map[string]any{"type": "string", "description": "Target repository key for update_repo, upsert_finding, or get filter."},
					"workspace_id":   map[string]any{"type": "string", "description": "Optional associated baseline workspace_id."},
					"status":         map[string]any{"type": "string", "description": "Repo status (pending|in_progress|reviewed|skipped|blocked) or finding status (open|fixed|wontfix|issue_filed)."},
					"reviewed_sha":   map[string]any{"type": "string", "description": "Reviewed commit SHA (auto-filled from workspace BaseSHA when status='reviewed' and omitted)."},
					"summary":        map[string]any{"type": "string", "description": "Concise repository audit summary."},
					"reviewer_note":  map[string]any{"type": "string", "description": "Optional handoff note for subsequent conversations."},
					"tags":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional tags (e.g. 'layer:2')."},
					"tag":            map[string]any{"type": "string", "description": "Optional tag filter for action='next_batch'."},
					"batch_size":     map[string]any{"type": "integer", "description": "Repos returned by action='next_batch' (default 5, max 10)."},
					"finding_id":     map[string]any{"type": "string", "description": "Existing finding ID to update or delete."},
					"severity":       map[string]any{"type": "string", "enum": []string{"P0", "P1", "P2", "P3"}, "description": "Finding severity or get filter."},
					"category":       map[string]any{"type": "string", "enum": []string{"arch", "security", "quality", "debt", "docs", "deps", "perf", "test"}, "description": "Finding category."},
					"path":           map[string]any{"type": "string", "description": "Repository-relative file path for the finding."},
					"line":           map[string]any{"type": "integer", "description": "1-based source line number for the finding."},
					"evidence":       map[string]any{"type": "string", "description": "Concrete grounded evidence snippet/summary."},
					"recommendation": map[string]any{"type": "string", "description": "Recommended remediation."},
					"issue_url":      map[string]any{"type": "string", "description": "Optional http(s) URL of a linked GitHub Issue."},
					"findings": map[string]any{
						"type":        "array",
						"description": "For action='batch_record': up to 50 structured findings to upsert atomically in one call.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"finding_id":     map[string]any{"type": "string"},
								"repo":           map[string]any{"type": "string"},
								"workspace_id":   map[string]any{"type": "string"},
								"severity":       map[string]any{"type": "string", "enum": []string{"P0", "P1", "P2", "P3"}},
								"category":       map[string]any{"type": "string", "enum": []string{"arch", "security", "quality", "debt", "docs", "deps", "perf", "test"}},
								"path":           map[string]any{"type": "string"},
								"line":           map[string]any{"type": "integer"},
								"title":          map[string]any{"type": "string"},
								"evidence":       map[string]any{"type": "string"},
								"recommendation": map[string]any{"type": "string"},
								"status":         map[string]any{"type": "string", "enum": []string{"open", "fixed", "wontfix", "issue_filed"}},
								"issue_url":      map[string]any{"type": "string"},
							},
							"required": []string{"repo", "title"},
						},
					},
					"repo_updates": map[string]any{
						"type":        "array",
						"description": "For action='batch_record': up to 20 repository progress updates to apply atomically in one call (auto-stamps reviewed_sha when status='reviewed').",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"repo":          map[string]any{"type": "string"},
								"workspace_id":  map[string]any{"type": "string"},
								"status":        map[string]any{"type": "string", "enum": []string{"pending", "in_progress", "reviewed", "skipped", "blocked"}},
								"reviewed_sha":  map[string]any{"type": "string"},
								"summary":       map[string]any{"type": "string"},
								"reviewer_note": map[string]any{"type": "string"},
								"tags":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							},
							"required": []string{"repo"},
						},
					},
					"delete_finding_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "For action='batch_record': up to 50 finding IDs to delete atomically in the same call.",
					},
					"offset":    map[string]any{"type": "integer", "description": "Byte offset for action='export' pagination (default 0)."},
					"max_bytes": map[string]any{"type": "integer", "description": "Maximum bytes per export page (default and max 49152)."},
				},
			},
		},
	}
}

// InitEnvCatalog returns the opt-in host-side workspace dev environment bootstrap tool.
func InitEnvCatalog() []ToolSpec {
	wsProp := map[string]any{
		"type":        "string",
		"description": "Target mutable session workspace identifier.",
	}
	return []ToolSpec{
		{
			Name:         "init_workspace_env",
			Description:  "Initialize a workspace's dev environment on the host: detect manifests, bind shared offline caches (Bazel disk_cache/distdir, Go, npm/pnpm, Python/uv, LLVM/ccache), generate untracked .bazelrc.user, and optionally run safe lockfile-only dependency prewarm (--ignore-scripts, zero arbitrary scripts).",
			RequiredMode: workspace.ModeWrite,
			Annotations: ToolAnnotations{
				Title:           "Initialize Workspace Dev Env",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": wsProp,
					"profiles": map[string]any{
						"type":        "array",
						"description": "Tool profiles to initialize (default auto-detected from manifests: bazel, go, npm, python, llvm).",
						"items": map[string]any{
							"type": "string",
							"enum": []string{"auto", "all", "bazel", "go", "npm", "python", "llvm"},
						},
					},
					"bazel_version":              map[string]any{"type": "string", "description": "Optional Bazel version override (defaults to workspace .bazelversion or 9.4.0)."},
					"configure_bazelrc":          map[string]any{"type": "boolean", "description": "Write git-excluded .bazelrc.user pointing to shared disk_cache, repository_cache, distdir, and BCR (default true when Bazel profile active)."},
					"prewarm":                    map[string]any{"type": "boolean", "description": "Run allowlisted host-side dependency prewarm (go mod download, bazel fetch, pnpm fetch --ignore-scripts, uv sync --frozen --no-install-project)."},
					"install_missing_toolchains": map[string]any{"type": "boolean", "description": "Install missing managed toolchains into DataDir/toolchains without root when true."},
					"switch_workspace":           map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"workspace_id"},
			},
		},
		{
			Name:         "dev_env",
			Description:  "Inspect installed local toolchains (doctor), diagnose proxy/mirror connectivity across Go/npm/Bazel/GitHub/Docker/Python/Rust (net_diagnose), inspect or configure non-secret mirror/proxy profiles (mirror_get/mirror_set/proxy_get/proxy_set), list the curated software registry (list_catalog), dry-run installation plans (plan), or install/upgrade allowlisted local development software (g++, clang, llvm, rust, npm, python/uv, go, bazelisk, gh, etc.) (RFC-0027).",
			RequiredMode: workspace.ModeRead,
			Annotations: ToolAnnotations{
				Title:           "Manage Dev Environment, Toolchains & Mirrors",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"doctor", "net_diagnose", "mirror_get", "mirror_set", "proxy_get", "proxy_set", "list_catalog", "plan", "install", "upgrade", "init_workspace"},
						"description": "Environment action: doctor/net_diagnose/mirror_get/proxy_get/list_catalog/plan (read-only), mirror_set/proxy_set (host non-secret config), install/upgrade (requires exec mode; system_pkg requires Tier C approval), or init_workspace.",
					},
					"toolchains": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Curated logical toolchain IDs (e.g. ['cpp-gcc', 'cpp-clang-llvm', 'rust', 'python-uv', 'node-ts', 'go', 'gh']).",
					},
					"ecosystems": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string", "enum": []string{"go", "npm", "pnpm", "bazel", "github", "docker", "python", "rust"}},
						"description": "Target ecosystems for net_diagnose or mirror_get (defaults to all curated ecosystems).",
					},
					"mirror_preset": map[string]any{
						"type":        "string",
						"enum":        []string{"direct", "cn-mirrors", "custom"},
						"description": "Optional curated mirror preset for mirror_set (e.g. 'cn-mirrors' configures goproxy.cn, npmmirror, tuna PyPI, rsproxy).",
					},
					"mirrors": map[string]any{
						"type":                 "object",
						"additionalProperties": map[string]any{"type": "string"},
						"description":          "Per-ecosystem non-secret mirror URL map for mirror_set (e.g. {'go': 'https://goproxy.cn,direct', 'npm': 'https://registry.npmmirror.com/'}).",
					},
					"http_proxy":  map[string]any{"type": "string", "description": "Optional non-secret HTTP proxy URL for proxy_set (credentials must never be embedded in plaintext)."},
					"https_proxy": map[string]any{"type": "string", "description": "Optional non-secret HTTPS proxy URL for proxy_set."},
					"no_proxy":    map[string]any{"type": "string", "description": "Optional comma-separated NO_PROXY host list for proxy_set."},
					"versions": map[string]any{
						"type":                 "object",
						"additionalProperties": map[string]any{"type": "string"},
						"description":          "Optional map of toolchain ID -> version pin (e.g. {'rust': '1.84.0', 'python-uv': '3.12'}).",
					},
					"workspace_id":     wsProp,
					"confirm":          map[string]any{"type": "boolean", "description": "Explicit confirmation required when installing system_pkg toolchains or applying host-wide proxy changes."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"action"},
			},
		},
	}
}
