# Agent Guidelines — graft-common

> **Project**: `github.com/dervgen/graft-common` — Apache-2.0 Graft domain contract module (Go `1.27.5`), depending exclusively on `github.com/dervgen/solum/core` (zero third-party external dependencies), consumed by `dervgen/graft-server` (`graft-console`) and `dervgen/graft-client` (`graft-agent`).
> **Core Handbook & Review Skill**: [docs/core-handbook.md](docs/core-handbook.md) · [.agents/skills/graft-common-review/SKILL.md](.agents/skills/graft-common-review/SKILL.md)

## 1. Design Philosophy & Hard Boundaries

- **Domain Contracts on `solum/core` Only (`go 1.27.5`)**: `go.mod` may only require `github.com/dervgen/solum/core` (which itself has zero external dependencies). Never introduce third-party Go modules, database drivers, HTTP frameworks, or heavy SDKs here. Generic OS/crypto/HTTP/clock/redaction primitives belong in `github.com/dervgen/solum/core`.
- **Strictly Graft Domain Contracts**: Never import or reference `graft-server`, `graft-client`, internal control-plane paths, private module paths, or private infrastructure IPs/secrets. Control-plane-specific behavior (such as private route normalization) must stay injected via callbacks/options (e.g., `solum/core/metrics.HTTPOptions.RouteNormalizer`).
- **Apache-2.0 Open-Source Hygiene**: Every file, comment, test fixture, and commit must be safe for public Apache-2.0 distribution. Never commit tokens, private keys, internal IPs, or proprietary test payloads.
- **Cross-Platform Purity**: Keep core code portable across `linux`, `darwin`, and `windows` (`CGO_ENABLED=0`). Isolate OS-specific syscalls behind build-tagged `*_unix.go`, `*_linux.go`, `*_windows.go`, and `*_other.go` files.

## 2. Package Layout (7 Packages)

Alongside `design-tokens/`, `graft-common` provides 7 Go domain-contract packages. Generic stdlib primitives (`atomicfile`, `audit`, `backoff`, `clock`, `deviceauth`, `diskfree`, `envelope`, `gitx`, `httpx`, `metrics`, `redact`, `trace`) live in [`github.com/dervgen/solum/core`](https://github.com/dervgen/solum).

| Package | Responsibility | Key Files / Platform Splits |
|---|---|---|
| `configspec` | Remote agent configuration risk-tier classification (`TierRead`/`TierTighten`/`TierExpand`/`TierImmutable`, locking `extensions`, `trusted_actions`, `cloud_templates`), RFC 7396 merge patch application, and secret validation/redaction (`SecretModeBlock`/`SecretModeWarn`) | `classifier.go`, `classifier_sections.go`, `secrets.go`, `merge_patch.go`, `options.go`, `classifier_test.go`, `options_test.go` |
| `mcpscope` | Canonical 19-scope MCP permission vocabulary, implication/denial closures, 54+ tool and dual-mode action mappings, OAuth scope parsing, and per-agent MCP scope policy helpers (`AgentScopePolicy`, default all allowed) | `catalog.go`, `mapping.go`, `agent_policy.go`, `mcpscope_test.go` |
| `nodelabels` | Graft-domain wrapper (`graft.somlab.top` system/hardware & read-only RFC-0035 `sdk-{xcode,android,flutter,msbuild}` probe prefix, rejecting/stripping forged `sdk-*` user labels) over `solum/core/nodelabels` Kubernetes-style label validation and selectors | `labels.go`, `labels_test.go` |
| `protocol` | Shared Console <-> Agent <-> Plugin wire contracts (`AgentSummary`, `AgentHeartbeatRequest`, `UpdateStatusSummary`, `ActionDescriptor`, `PluginToolSummary`, `PolicyExplanation`, SSE framing, WebRTC signaling, dependency health, and embedded `tools.json` / `curated_presets.json` / `contract.json` / `design-tokens.json` SSOT) | `types.go`, `actions.go`, `plugin_tools.go`, `plugin_presets.go`, `policy_explain.go`, `dependencies.go`, `health.go`, `caps.go`, `sse.go`, `tools_contract.go`, `tools.json`, `curated_presets.json`, `contract.json`, `design-tokens.json` |
| `redact` | Graft-domain wrapper registering the 6 Graft credential/cookie redaction patterns (`gcs_`, `gagt1_`/`gplg1_`/`gkey1_`, `grft1.`, `grftr1_`, `code_`/`rdt_`, `graft_oidc_sess=`/`graft_oidc_tx=`) onto `solum/core/redact` (`GraftPatternRules`, `RegisterGraftPatterns`, `NewRedactor`, `NewRedactorWithRules`, `NewSlogHandler`) | `redact.go`, `redact_test.go` |
| `toolspec` | Shared MCP tool catalog (**54 core tools**, including `sandbox_manage`, RFC-0030 `list_actions`/`run_action`, RFC-0035 cross-platform `build_project`/`run_tests` `xcodebuild`/`msbuild`/`flutter`/`tauri` & 7 OS/App Store `package_publish` ecosystems `appstore`/`testflight`/`macos_notarize`/`google_play`/`msstore`/`winget`/`homebrew`, and Top-16 `OutputSchema` definitions), RFC-0027 9-subcategory `dev.*` taxonomy, curated toolchain/mirror/release registries (incl. 4 cross-platform SDK toolchains), capability policy (`CapabilityPolicy`), sandboxed exec SSOT (incl. `apple`/`android`/`windows-native` profiles), policy warnings, and **66 `ErrorCode` constants** (`E_OK` + 65) | `catalog.go`, `catalog_dev.go`, `catalog_fleet_env.go`, `catalog_github.go`, `catalog_remote.go`, `catalog_policy.go`, `output_schemas.go`, `dev_taxonomy.go`, `toolchains.go`, `errors.go`, `failure.go`, `sandbox_exec.go`, `warnings.go`, `catalog_contract_test.go`, `rfc0035_cross_platform_test.go` |
| `workspace` | Workspace & RFC-0026 Workdir/Worktree models, permission modes (`read`/`write`/`exec`), zero-I/O baseline deduplication planner (`PlanBaselineDeduplication`), sensitive-path checks (`IsSensitivePath`), safe `os.OpenRoot`/`O_NOFOLLOW` helpers, `bwrap` masking & `.npmrc` sanitization, conflict detection, and notes/fleet/review stores | `workspace.go`, `workdir.go`, `baseline_dedup.go`, `workspace_paths.go`, `workspace_store.go`, `bwrap_mask.go`, `npmrc_sanitize.go`, `conflicts.go`, `fleet.go`, `fleet_manifest.go`, `notes.go`, `review_ledger.go`, `review_ledger_mutations.go`, `review_ledger_render.go`, `open_nofollow_{unix,windows,other}.go`, `procgroup.go` |

## 3. Non-Negotiable Security & Compatibility Invariants

1. **Path & Symlink Safety**: All `workspace` file and workdir helpers must enforce `os.OpenRoot`, `O_NOFOLLOW`, case-insensitive `.git` rejection, and `workspace.IsSensitivePath`, plus read-only `nodelabels` `sdk-*` reservation (`SanitizeUserLabels` / `MergeEffectiveLabels`). Never weaken sensitive path filters.
2. **Secret Validation & Redaction Delegation**: `configspec` (`ValidateNoSecrets`) and `workspace` (`.npmrc` sanitization / `bwrap` secret masking) must never persist or leak raw credentials. Downstream Graft binaries construct redactors via `graft-common/redact` (which wraps `solum/core/redact.Redactor` with all 6 Graft-specific token/cookie patterns); generic `audit`, `trace`, `redact`, and `metrics` engines live in `solum/core`.
3. **Go Style & Memory Alignment (`R-GO-02`)**: Follow Google Go Style (consumer-defined minimal interfaces, `ctx` first argument, `%w` error wrapping, lowercase error messages without trailing punctuation, no shadowing of builtins such as `min`/`max`) and optimize struct field layout via `fieldalignment` (`govet` `enable-all: true` + `golangci-lint` v2 zero-warning gate) with preallocated slices on hot paths.
4. **Atomic Persistence & Git Safety**: Delegate `0600` atomic writes/locks and safe git ref validation to `solum/core/atomicfile` and `solum/core/gitx`.
5. **Backward Compatibility & Downstream Parity**:
   - Changes to `toolspec/catalog.go` or `toolspec/errors.go` are SSOT changes paired with `graft-common/protocol/tools.json` and consumed via Go module import by both `graft-server` (including `scripts/check-ssot-sync.sh`) and `graft-client` (including `extensions/graft-web-plugin/shared/tools.js` and `internal/tools/tools_ssot_test.go`).
   - Avoid breaking exported Go APIs without a coordinated SemVer release and downstream PRs in both `graft-server` and `graft-client`. (See Git SemVer tags / GitHub Releases for the latest release.)
6. **Design Token & UI Standards SSOT (`design-tokens/`)**:
   - `design-tokens/tokens.json` (rules in [design-tokens/STANDARDS.md](design-tokens/STANDARDS.md) and usage in [design-tokens/README.md](design-tokens/README.md)) is the cross-repo SSOT for Graft Indigo and SomLab Warm Paper palettes, typography scales, and radii.
   - Never hand-edit `design-tokens/generated/*`, `protocol/design-tokens.json`, or downstream generated files; never hardcode hex colors inside `design-tokens/gen-tokens.mjs`. Any change to `tokens.json` must pass `go test ./design-tokens/...` and be synced via `gen-tokens.mjs --write` / `--check` across `graft-common`, `graft-server`, `graft-client`, and `somlab-site`.

## 4. Verification Gates

```bash
just check        # ssot-check, tokens-check, fmt-check, vet, lint (golangci-lint), test-race
```

Equivalent direct commands (when `just` is unavailable):

```bash
test -z "$(gofmt -s -l .)"
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 golangci-lint run ./...
CGO_ENABLED=1 go test -race -count=1 ./...
```

On Windows without CGO/GCC installed, run `CGO_ENABLED=0 go test -count=1 ./...` locally and run `just test-race` on a Linux host before merging code changes.

When changing `design-tokens/`, also verify zero cross-repo drift (see [design-tokens/STANDARDS.md](design-tokens/STANDARDS.md)):

```bash
go test ./design-tokens/...
node design-tokens/gen-tokens.mjs --check \
  --server ../graft-server \
  --client ../graft-client \
  --site ../somlab-site
```

## 5. Release & Consumer Bump Workflow

1. Merge changes to `main` via isolated PR after `just check` passes.
2. Tag a SemVer release (`git tag -a vX.Y.Z <sha> -m "release: vX.Y.Z" && git push origin vX.Y.Z`).
3. Update both consumers separately:
   - `graft-server`: `go get github.com/dervgen/graft-common@vX.Y.Z && go mod tidy && just check`
   - `graft-client`: `go get github.com/dervgen/graft-common@vX.Y.Z && go mod tidy && just check`
4. If `toolspec` changed, keep `graft-common/protocol/tools.json` in sync and update the extension tool list (`extensions/graft-web-plugin/shared/tools.js`) in `graft-client`.

## 6. Git Worktree & PR Workflow

- Never push directly to `main`; use isolated `git worktree` branches following `branch -> PR -> review -> merge`.
- Conventional Commits & PR titles: `<type>(<scope>): <desc> [<model-tag>]` (no leading `[PLAN-xxxx]` prefix before `<type>`).
- PR body line 1: `> **Operated by**: \`<model-tag>\``.
- Format with `gofmt -s` and keep all text files UTF-8 without BOM and `LF` line endings.
