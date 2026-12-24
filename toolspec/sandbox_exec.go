package toolspec

import "slices"

// sandboxedExecTools lists the canonical MCP tools that execute local commands,
// toolchains, builds, tests, installs, or package publishing inside the agent's
// workspace sandbox (or directly on the host when SandboxTier is unsandboxed_trusted).
//
// Consumers (e.g. graft-server) use IsSandboxedExecTool as the single source of truth
// for RFC-0028 W_UNSANDBOXED_EXEC warnings and escalate_unsandboxed policy enforcement.
var sandboxedExecTools = []string{
	"build_project",
	"dev_env",
	"format_code",
	"init_workspace_env",
	"manage_deps",
	"package_publish",
	"run_check",
	"run_command",
	"run_custom",
	"run_recipe",
	"run_tests",
}

// IsSandboxedExecTool reports whether name is a local workspace execution tool
// subject to sandbox tier checks (W_UNSANDBOXED_EXEC / escalate_unsandboxed).
func IsSandboxedExecTool(name string) bool {
	_, ok := slices.BinarySearch(sandboxedExecTools, name)
	return ok
}

// SandboxedExecTools returns a sorted copy of all canonical sandboxed execution tool names.
func SandboxedExecTools() []string {
	return slices.Clone(sandboxedExecTools)
}
