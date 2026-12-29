package toolspec

import "github.com/dervgen/graft-common/workspace"

// SSHRemoteCatalog returns host-mediated SSH target inspection and execution tools.
func SSHRemoteCatalog() []ToolSpec {
	roDepsProp := map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Optional sibling workspace/baseline IDs (max 4) synced read-only alongside workspace_id.",
	}
	return []ToolSpec{
		{
			Name:         "ssh_list_targets",
			Description:  "List registered remote SSH test targets (host, port, OS, isolated work_root, allowed commands, verification status; never exposes private keys).",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyToolAnnotations("List SSH Targets"),
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:         "ssh_run_task",
			Description:  "Sync sanitized workspace code (never .git or secrets) to a host-registered SSH machine and execute a categorized allowlisted task (test, build, check, or diag). Prefer wait_seconds=180..300; if detached, poll with task_status and cancel with task_cancel.",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveToolAnnotations("Run Task via SSH Target"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"category":         map[string]any{"type": "string", "enum": []string{"test", "build", "check", "diag"}, "description": "Required execution category enforced against host command profiles and target allowlist."},
					"argv":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Allowlisted command argv to run remotely (e.g. [\"bazel\", \"test\", \"//tests:test_core\"])."},
					"target_id":        map[string]any{"type": "string", "description": "Registered SSH target identifier (optional when a single or default target is configured)."},
					"workspace_id":     map[string]any{"type": "string", "description": "Optional workspace or baseline ID to sync and execute inside."},
					"ro_deps":          roDepsProp,
					"subdir":           map[string]any{"type": "string", "description": "Optional relative working directory inside the synced workspace."},
					"sync":             map[string]any{"type": "boolean", "description": "Sync workspace snapshot before executing (default true when workspace_id is set)."},
					"wait_seconds":     map[string]any{"type": "integer", "description": "Synchronous wait window before returning running + task_id (0..300; prefer 180..300 to minimize polling prompts)."},
					"timeout_seconds":  map[string]any{"type": "integer", "description": "Remote command timeout ceiling (default 120, max 1800)."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"category", "argv"},
			},
		},
	}
}

// ColabCatalog returns host-mediated Google Colab runtime lifecycle and test execution tools.
func ColabCatalog() []ToolSpec {
	roDepsProp := map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Optional sibling workspace/baseline IDs (max 4) packed read-only alongside workspace_id.",
	}
	return []ToolSpec{
		{
			Name:         "colab_list",
			Description:  "List host Google Colab CLI availability, enrolled ADC account slots (CU balance/allowed GPUs without credentials), and active/recent VM leases.",
			RequiredMode: workspace.ModeRead,
			Annotations:  readOnlyToolAnnotations("List Colab Accounts & Leases"),
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:         "colab_apply",
			Description:  "Allocate a bounded Google Colab VM lease (CPU, CPU --high-mem, T4, T4 --high-mem, L4, A100/H100/G4 with confirm=true) with automatic account/tier failover and anti-idle auto-release TTL.",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveToolAnnotations("Apply Colab Runtime Lease"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"account_id":       map[string]any{"type": "string", "description": "Optional Colab account ID or alias (auto-selects eligible lowest-load account when omitted)."},
					"accelerator":      map[string]any{"type": "string", "description": "Requested runtime tier: CPU, CPU --high-mem, T4 (default), T4 --high-mem, L4, A100, H100, or G4."},
					"fallback_gpus":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional ordered fallback tiers on quota/availability errors."},
					"purpose":          map[string]any{"type": "string", "description": "Concise task label for lease tracking."},
					"workspace_id":     map[string]any{"type": "string", "description": "Optional associated workspace_id."},
					"ttl":              map[string]any{"type": "string", "description": "Max lease duration (e.g. 30m, 1h; default 1h, max 4h)."},
					"idle_ttl":         map[string]any{"type": "string", "description": "Auto-stop inactivity timeout (default 15m)."},
					"confirm":          map[string]any{"type": "boolean", "description": "Required confirm=true when requesting expensive A100, H100, or G4 GPUs."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
			},
		},
		{
			Name:         "colab_run_task",
			Description:  "Upload sanitized workspace files (optional) to an active Colab lease and execute a categorized allowlisted task (test, build, check, or gpu_diag) inside an isolated timestamped /tmp directory with strict GRAFT_EXIT_CODE sentinel checking (prefer wait_seconds=180..300; if detached, poll with task_status and cancel with task_cancel).",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveToolAnnotations("Run Task on Colab Lease"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lease_id":         map[string]any{"type": "string", "description": "Active Colab lease identifier from colab_apply."},
					"category":         map[string]any{"type": "string", "enum": []string{"test", "build", "check", "gpu_diag"}, "description": "Required execution category enforced against allowed commands."},
					"argv":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Allowlisted command argv to run inside Colab (e.g. [\"pytest\", \"-q\"] or [\"nvidia-smi\"])."},
					"workspace_id":     map[string]any{"type": "string", "description": "Optional workspace or baseline ID to upload cleanly into the Colab run dir."},
					"ro_deps":          roDepsProp,
					"subdir":           map[string]any{"type": "string", "description": "Optional relative working directory inside the uploaded workspace."},
					"python_env":       map[string]any{"type": "string", "enum": []string{"auto", "venv312", "system"}, "description": "Python interpreter selection for python/pytest (auto prefers /content/.cache/venv312 or /content/venv312 when present)."},
					"wait_seconds":     map[string]any{"type": "integer", "description": "Synchronous wait window before returning running + task_id (0..300; prefer 180..300 to minimize polling prompts)."},
					"timeout_seconds":  map[string]any{"type": "integer", "description": "Execution timeout ceiling (default 300, max 1800)."},
					"switch_workspace": map[string]any{"type": "boolean", "description": "Explicitly allow switching away from the session's bound workspace."},
				},
				"required": []string{"lease_id", "category", "argv"},
			},
		},
		{
			Name:         "colab_release",
			Description:  "Immediately stop and release an active Google Colab VM lease to halt billing, verifying disappearance from active Colab sessions.",
			RequiredMode: workspace.ModeExec,
			Annotations:  destructiveToolAnnotations("Release Colab Lease"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lease_id": map[string]any{"type": "string", "description": "Colab lease identifier to stop and release."},
				},
				"required": []string{"lease_id"},
			},
		},
	}
}
