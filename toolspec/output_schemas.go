package toolspec

// TopOutputSchemaTools returns the canonical Top-16 high-frequency MCP tools that carry
// structured JSON Schema OutputSchema definitions in the shared catalog.
func TopOutputSchemaTools() []string {
	return []string{
		"list_workspaces",
		"workspace_context",
		"list_files",
		"search_text",
		"read_file",
		"edit_file",
		"git_inspect",
		"run_tests",
		"build_project",
		"run_check",
		"create_workdir",
		"add_worktree",
		"github_submit_pr",
		"task_status",
		"list_actions",
		"run_action",
	}
}

func attachOutputSchemas(specs []ToolSpec) []ToolSpec {
	for i := range specs {
		if schema := toolOutputSchema(specs[i].Name); schema != nil {
			specs[i].OutputSchema = schema
		}
	}
	return specs
}

func toolOutputSchema(name string) map[string]any {
	strProp := func(desc string) map[string]any {
		return map[string]any{"type": "string", "description": desc}
	}
	intProp := func(desc string) map[string]any {
		return map[string]any{"type": "integer", "description": desc}
	}
	boolProp := func(desc string) map[string]any {
		return map[string]any{"type": "boolean", "description": desc}
	}
	strArrayProp := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	objArrayProp := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": desc}
	}
	objProp := func(desc string) map[string]any {
		return map[string]any{"type": "object", "description": desc}
	}

	switch name {
	case "list_workspaces":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspaces":           objArrayProp("Active baseline workspace summaries."),
				"count":                intProp("Number of baseline workspaces returned."),
				"active_session_count": intProp("Number of active session workspaces on the agent."),
				"session_workspaces":   objArrayProp("Session worktrees visible in this scope (current session only by default on dedicated sessions; all active session worktrees sorted by last_used_at DESC when all=true)."),
				"total_session_count":  intProp("Total matched session workspaces before limit truncation when all=true."),
				"truncated":            boolProp("True when session_workspaces was truncated by limit under all=true."),
				"binding_scope":        strProp("Optional binding scope indicator (e.g. 'transport_pooled' on pooled clients when all=true)."),
				"mirrors":              strArrayProp("Available host bare repository mirrors."),
				"capabilities":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "boolean"}, "description": "Enabled MCP capability flags."},
				"workdirs":             objArrayProp("Active session workdirs (current session when include_workdirs=true, or all active workdirs when all=true)."),
				"stale_count":          intProp("Count of baselines older than the configured staleness threshold."),
				"hint":                 strProp("Next-step operational guidance."),
			},
			"required": []string{"workspaces", "count", "mirrors", "capabilities"},
		}
	case "workspace_context":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id":          strProp("Target workspace identifier."),
				"repo":                  strProp("Repository name or slug."),
				"branch":                strProp("Current git branch."),
				"mode":                  strProp("Workspace permission ceiling."),
				"path":                  strProp("Inspected workspace-relative path."),
				"rules":                 objArrayProp("Discovered instruction and governance rule entries."),
				"rules_count":           intProp("Number of rule entries returned."),
				"skills":                objArrayProp("Progressive skill index entries."),
				"skills_count":          intProp("Number of skill entries returned."),
				"toolchain":             objProp("Detected project manifests, build/test tools, and recipes."),
				"recipes":               objProp("Runnable project recipes grouped by runner."),
				"custom_commands":       objArrayProp("Registered custom_commands aliases."),
				"notes":                 objProp("Persisted workspace notes outside git diff."),
				"repo_contract_summary": objProp("Summary of .agents/graft.json including playbooks."),
				"repo_map":              objProp("Compact directory and symbol outline when requested."),
				"truncated":             boolProp("True when one or more sections hit budget limits."),
			},
			"required": []string{"workspace_id", "path"},
		}
	case "list_files":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id":     strProp("Target workspace identifier."),
				"path":             strProp("Listed workspace-relative directory path."),
				"entry_type":       strProp("Filter applied: files, dirs, or all."),
				"entries":          strArrayProp("Matched workspace-relative entries."),
				"count":            intProp("Number of entries in this page."),
				"offset":           intProp("Zero-based pagination offset."),
				"next_offset":      intProp("Next offset to pass when has_more=true."),
				"total_matched":    intProp("Total matched entries when known."),
				"has_more":         boolProp("True when additional entries remain."),
				"truncated":        boolProp("True when output was capped by max_entries."),
				"ignored_filtered": boolProp("True when .gitignore/cache filtering was active."),
			},
			"required": []string{"workspace_id", "path", "entries", "count", "has_more"},
		}
	case "search_text":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id": strProp("Target workspace identifier."),
				"query":        strProp("Executed search query."),
				"mode":         strProp("Output mode: matches, files_only, or count."),
				"engine":       strProp("Search backend used (rg or go)."),
				"matches":      objArrayProp("Matched lines with path, line number, and snippet."),
				"files":        strArrayProp("Matched file paths when mode='files_only'."),
				"counts":       map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "integer"}, "description": "Per-file match counts when mode='count'."},
				"count":        intProp("Total items returned."),
				"truncated":    boolProp("True when matches hit max_matches cap."),
			},
			"required": []string{"workspace_id", "query", "count"},
		}
	case "read_file":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id":    strProp("Target workspace identifier."),
				"path":            strProp("Workspace-relative file path."),
				"mode":            strProp("Read mode: lines, outline, or image."),
				"content":         strProp("Formatted line slice or outline text."),
				"start_line":      intProp("1-based start line returned."),
				"end_line":        intProp("1-based inclusive end line returned."),
				"total_lines":     intProp("Total line count in the file."),
				"lines_read":      intProp("Number of lines included in content."),
				"next_start_line": intProp("Next 1-based start_line when has_more=true."),
				"has_more":        boolProp("True when unread lines remain after end_line."),
				"truncated":       boolProp("True when response hit line or byte budget."),
				"files":           objArrayProp("Per-file results for batch file reads."),
				"ranges":          objArrayProp("Per-range slices for multi-range reads."),
				"outline":         objArrayProp("Structural symbols when mode='outline'."),
			},
			"required": []string{"workspace_id"},
		}
	case "edit_file":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id":        strProp("Target workspace identifier."),
				"path":                strProp("Edited workspace-relative file path."),
				"created":             boolProp("True when a new file was created."),
				"deleted":             boolProp("True when a file was deleted."),
				"renamed_to":          strProp("Destination path when a file was renamed."),
				"edits_applied":       intProp("Count of exact text replacements applied."),
				"bytes":               intProp("Resulting file size in bytes."),
				"summary":             strArrayProp("Per-edit line and delta summaries."),
				"auto_diff":           strProp("Bounded unified diff of applied changes."),
				"auto_diff_truncated": boolProp("True when auto_diff was truncated."),
				"lint_hints":          objArrayProp("Fast read-only post-edit diagnostic hints."),
				"batch_results":       objArrayProp("Per-file outcomes when batch_edits was used."),
			},
			"required": []string{"workspace_id"},
		}
	case "git_inspect":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id": strProp("Target workspace identifier."),
				"action":       strProp("Executed git_inspect action."),
				"branch":       strProp("Current git branch name."),
				"head_sha":     strProp("Current HEAD commit SHA."),
				"clean":        boolProp("True when working tree has no tracked or untracked changes."),
				"diff":         strProp("Paginated unified diff or commit show output."),
				"stat":         strProp("Diff summary statistics."),
				"entries":      objArrayProp("Git log commit entries."),
				"conflicts":    objArrayProp("Unmerged conflict files and marker hunks."),
				"lines":        objArrayProp("Blame line annotations."),
				"offset":       intProp("Byte offset for paginated diff/show output."),
				"total_bytes":  intProp("Total diff/show payload size in bytes."),
				"has_more":     boolProp("True when additional diff/show bytes remain."),
				"truncated":    boolProp("True when output was truncated."),
			},
			"required": []string{"workspace_id", "action"},
		}
	case "run_tests":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id": strProp("Target workspace identifier."),
				"status":       strProp("Execution status (completed, running, failed, timed_out)."),
				"task_id":      strProp("Background task identifier when detached."),
				"runner":       strProp("Resolved test runner name."),
				"argv":         strArrayProp("Executed command argv."),
				"exit_code":    intProp("Process exit code."),
				"duration_ms":  intProp("Wall-clock duration in milliseconds."),
				"output":       strProp("Redacted combined stdout/stderr output."),
				"timed_out":    boolProp("True when execution hit timeout_seconds."),
				"killed":       boolProp("True when execution was terminated."),
				"truncated":    boolProp("True when captured output exceeded budget."),
			},
			"required": []string{"workspace_id", "status"},
		}
	case "build_project":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id": strProp("Target workspace identifier."),
				"status":       strProp("Execution status (completed, running, failed, timed_out)."),
				"task_id":      strProp("Background task identifier when detached."),
				"tool":         strProp("Resolved build tool name."),
				"argv":         strArrayProp("Executed command argv."),
				"exit_code":    intProp("Process exit code."),
				"duration_ms":  intProp("Wall-clock duration in milliseconds."),
				"output":       strProp("Redacted combined stdout/stderr output."),
				"timed_out":    boolProp("True when execution hit timeout_seconds."),
				"killed":       boolProp("True when execution was terminated."),
				"truncated":    boolProp("True when captured output exceeded budget."),
			},
			"required": []string{"workspace_id", "status"},
		}
	case "run_check":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id": strProp("Target workspace identifier."),
				"status":       strProp("Execution status (completed, running, failed, timed_out)."),
				"task_id":      strProp("Background task identifier when detached."),
				"checks":       objArrayProp("Per-check command outcomes."),
				"exit_code":    intProp("Aggregate exit code."),
				"duration_ms":  intProp("Wall-clock duration in milliseconds."),
				"output":       strProp("Redacted combined check output."),
				"timed_out":    boolProp("True when execution hit timeout_seconds."),
				"truncated":    boolProp("True when captured output exceeded budget."),
			},
			"required": []string{"workspace_id", "status"},
		}
	case "create_workdir":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workdir_id": strProp("Created RFC-0026 workdir identifier (wd_<12hex>)."),
				"purpose":    strProp("Sanitized task purpose label."),
				"mode":       strProp("Effective workdir permission ceiling."),
				"status":     strProp("Workdir lifecycle status."),
				"ro_mounts":  objArrayProp("Attached read-only companion repository mounts."),
				"worktrees":  objArrayProp("Materialized writable repository worktrees."),
				"expires_at": strProp("RFC 3339 expiration timestamp."),
			},
			"required": []string{"workdir_id", "mode"},
		}
	case "add_worktree":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workdir_id":      strProp("Parent workdir identifier (wd_<12hex>)."),
				"worktree_id":     strProp("Created worktree identifier (wt_<12hex>)."),
				"workspace_id":    strProp("Workspace identifier usable in workspace-scoped tools."),
				"alias":           strProp("Repository mount alias under /workspace/<alias>."),
				"repo":            strProp("Repository name or slug."),
				"branch":          strProp("Checked-out feature branch name."),
				"base_sha":        strProp("Base commit SHA."),
				"base_ref":        strProp("Resolved git ref used as the base commit (e.g. 'origin/main')."),
				"base_ref_source": strProp("Classification of how base_ref was resolved (remote_head, remote_default, remote_hint, local_default, local_head, explicit_ref, explicit_sha)."),
				"base_ref_note":   strProp("Optional note emitted when the resolved base commit differs from the source checkout HEAD."),
				"storage_backend": strProp("Resolved isolation storage backend."),
			},
			"required": []string{"workdir_id", "worktree_id", "alias"},
		}
	case "github_submit_pr":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"branch":      strProp("Pushed feature branch name."),
				"head_sha":    strProp("Head commit SHA submitted to GitHub."),
				"pushed":      boolProp("True when commits were pushed to origin."),
				"pr_existed":  boolProp("True when an existing open PR for the branch was reused."),
				"pr":          objProp("Created or reused GitHub Pull Request metadata."),
				"workspace":   objProp("Updated workspace metadata."),
				"console_url": strProp("Optional Graft Console inspection URL."),
				"preflight":   objProp("Preflight verification report when preflight_only=true."),
			},
			"required": []string{"branch", "pushed"},
		}
	case "task_status":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id":      strProp("Background task identifier."),
				"workspace_id": strProp("Associated workspace identifier."),
				"runner":       strProp("Execution runner (local, ssh, colab)."),
				"status":       strProp("Current task state (running, completed, failed, canceled, timed_out)."),
				"exit_code":    intProp("Exit code when finished."),
				"duration_ms":  intProp("Elapsed wall-clock duration in milliseconds."),
				"output":       strProp("Redacted captured output page."),
				"offset_bytes": intProp("Byte offset of the returned output page."),
				"total_bytes":  intProp("Total captured output bytes."),
				"has_more":     boolProp("True when unread output bytes remain."),
				"truncated":    boolProp("True when total output exceeded retention cap."),
			},
			"required": []string{"task_id", "status"},
		}
	case "list_actions":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id": strProp("Target workspace identifier when scoped to a repository."),
				"actions": map[string]any{
					"type":        "array",
					"description": "Available host extensions and repository playbook actions.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"action_id":       strProp("Action identifier (optionally namespaced as repo:<id> or host:<id>)."),
							"source":          strProp("Origin: host_extension or repo_playbook."),
							"kind":            strProp("Execution kind: orchestrated, repo_script, or host_extension."),
							"category":        strProp("Action category (deploy, release, test, build, ops, cloud, diag)."),
							"summary":         strProp("Concise action description."),
							"doc":             strProp("Optional workspace-relative playbook Markdown path."),
							"trusted":         boolProp("True when locally registered or SHA-256 trust-pinned."),
							"trust_status":    strProp("Trust pin state (trusted, untrusted, hash_mismatch)."),
							"trust_hint":      strProp("Local CLI command to inspect/trust when untrusted or drifted."),
							"effective_tier":  strProp("Baseline risk tier (A, B, or C)."),
							"default_dry_run": boolProp("True when Tier B/C execution defaults to dry_run=true."),
							"args_schema":     objProp("Declarative parameter validation schema."),
						},
						"required": []string{"action_id", "source", "category", "trusted", "effective_tier"},
					},
				},
				"cloud_readiness": objProp("Non-sensitive readiness summary for built-in cloud plugins (gcp, colab, gdrive)."),
			},
			"required": []string{"actions"},
		}
	case "run_action":
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace_id":   strProp("Target workspace identifier when applicable."),
				"action_id":      strProp("Executed action identifier."),
				"source":         strProp("Action origin (host_extension or repo_playbook)."),
				"effective_tier": strProp("Evaluated monotonic risk tier (A, B, or C)."),
				"dry_run":        boolProp("True when executed in preview/dry-run mode."),
				"status":         strProp("Execution status (completed, running, failed, timed_out, canceled)."),
				"task_id":        strProp("Background task identifier when async=true or detached."),
				"exit_code":      intProp("Process exit code when completed synchronously."),
				"duration_ms":    intProp("Wall-clock execution duration in milliseconds."),
				"output":         strProp("Redacted combined stdout/stderr output or dry-run preview."),
				"truncated":      boolProp("True when output exceeded retention budget."),
			},
			"required": []string{"action_id", "effective_tier", "dry_run", "status"},
		}
	default:
		return nil
	}
}
