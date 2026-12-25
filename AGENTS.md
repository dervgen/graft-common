# Agent Guidelines — graft-common

> **Project**: `github.com/dervgen/graft-common` — Zero-dependency (Go stdlib only), Apache-2.0 shared foundation module consumed by `dervgen/graft-server` (`graft-console`) and `dervgen/graft-client` (`graft-agent`).

## 1. Design Philosophy & Hard Boundaries

- **Go Stdlib Only (`go 1.27.4`)**: `go.mod` must have **zero** `require` blocks or external dependencies. Do not introduce third-party Go modules here.
- **Strictly Layer 0 Shared Primitives**: Never import or reference `graft-server`, `graft-client`, internal control-plane paths, private module names (`github.com/sautille-stroke/*`), or private infrastructure IPs/secrets. Control-plane-specific behavior (such as private route normalization) must stay injected via callbacks/options (e.g., `telemetry.HTTPOptions.RouteNormalizer`).
- **Apache-2.0 Open-Source Hygiene**: Every file, comment, test fixture, and commit must be safe for public Apache-2.0 distribution. Never commit tokens, private keys, internal IPs, or proprietary test payloads.
- **Cross-Platform Purity**: Keep core code portable across `linux`, `darwin`, and `windows` (`CGO_ENABLED=0`). Isolate OS-specific syscalls behind build-tagged `*_unix.go`, `*_linux.go`, `*_freebsd.go`, `*_windows.go`, and `*_other.go` files.

## 2. Package Layout (13 Packages)

| Package | Responsibility | Key Files / Platform Splits |
|---|---|---|
| `atomicfile` | `0600` atomic temp-write + fsync + rename, symlink-safe bounded reads (`ReadFileNoFollow`), and `DirLock`/`SyncDir` (`atomicfile_windows.go` uses `LockFileEx`, `FILE_FLAG_OPEN_REPARSE_POINT`, and `FILE_TYPE_DISK`; `atomicfile_other.go` covers `!unix && !windows`) | `atomicfile.go`, `atomicfile_unix.go`, `atomicfile_windows.go`, `atomicfile_windows_test.go`, `atomicfile_other.go` |
| `backoff` | Overflow-safe exponential backoff with capped symmetric jitter, explicit `Reset()`, and context-aware `Wait()` | `backoff.go`, `backoff_test.go` |
| `clock` | Minimal `Clock`/`Timer`/`Ticker` abstraction with `Real()` and deterministic `Fake` clock (`Advance`, `Set`, `AwaitWaiters`) | `clock.go`, `fake.go`, `clock_test.go` |
| `configspec` | Remote agent configuration risk-tier classification (`TierRead`/`TierTighten`/`TierExpand`/`TierImmutable`), RFC 7396 merge patch application, and secret validation/redaction (`SecretModeBlock`/`SecretModeWarn`) | `classifier.go`, `options.go`, `classifier_test.go`, `options_test.go` |
| `deviceauth` | RFC 8628-style Device Code generation/validation (`XXXX-XXXX`), SHA-256 token digest/constant-time matching, non-loopback HTTPS URL checks, structured `APIError`/`IsFatalAuthError`, redirect-disabled `Client` (`Start`/`PollOnce`/`Poll`/`Revoke`), and `WriteDeviceError` | `code.go`, `errors.go`, `client.go`, `http.go`, `deviceauth_test.go` |
| `diskfree` | Cross-platform available filesystem byte probing (`AvailableBytes`) using stdlib syscalls only | `diskfree.go`, `diskfree_{unix,freebsd,windows,other}.go` |
| `envelope` | HKDF-SHA256 + AES-256-GCM credential envelopes, X25519 E2E `SealedBox`, master key decoding/rotation helpers, and SSRF-hardened outbound HTTP client | `envelope.go`, `http.go`, `sealed.go`, `envelope_ssrf_test.go`, `sealed_test.go` |
| `gitx` | Bounded `git` subprocess helpers disabling hooks (`core.hooksPath=/dev/null`), `IsSafeRef`/`IsSafeBranchName` validators, and process-group cleanup | `gitx.go`, `procgroup_unix.go`, `procgroup_other.go` |
| `httpx` | Unified JSON response/error envelopes, base-path normalization (`NormalizeBasePath`, `BasePathPrefixes`), and SSRF-hardened HTTPS URL/transport helpers (`ValidateSafeHTTPSURL`, `NewSafeHTTPClient`) | `httpx.go`, `safeclient.go`, `httpx_test.go`, `safeclient_test.go` |
| `nodelabels` | Kubernetes-style agent label validation, read-only system/hardware label synthesis, legacy flat-label migration, and label selectors (strictly rejecting security `tag:*`) | `labels.go`, `labels_test.go` |
| `telemetry` | Secret redaction (`Redactor`), structured `slog` helpers, session/sub-agent `Attribution`, W3C TraceContext, Prometheus metrics, OTLP span export, HTTP middleware (`RouteNormalizer`), and local audit recorder/query store | `redact.go`, `logger.go`, `attribution.go`, `metrics.go`, `trace.go`, `http.go`, `audit.go`, `recorder.go`, `query.go`, `open_{unix,windows,other}.go`, `proc_metrics_{linux,other}.go` |
| `toolspec` | Shared MCP tool catalog (**51 core tools**), RFC-0027 9-subcategory `dev.*` taxonomy, curated toolchain/mirror/release registries, capability policy (`CapabilityPolicy`), sandboxed exec SSOT, policy warnings, and **59 `ErrorCode` constants** (`E_OK` + 58) | `catalog.go`, `dev_taxonomy.go`, `toolchains.go`, `errors.go`, `failure.go`, `sandbox_exec.go`, `warnings.go`, `catalog_contract_test.go` |
| `workspace` | Workspace & RFC-0026 Workdir/Worktree models, permission modes (`read`/`write`/`exec`), sensitive-path checks (`IsSensitivePath`), safe `os.OpenRoot`/`O_NOFOLLOW` helpers, `bwrap` masking & `.npmrc` sanitization, conflict detection, and notes/fleet/review stores | `workspace.go`, `workdir.go`, `workspace_paths.go`, `workspace_store.go`, `bwrap_mask.go`, `npmrc_sanitize.go`, `conflicts.go`, `fleet.go`, `fleet_manifest.go`, `notes.go`, `review_ledger.go`, `open_nofollow_{unix,windows,other}.go`, `procgroup.go` |

## 3. Non-Negotiable Security & Compatibility Invariants

1. **Path & Symlink Safety**: Workspace and audit file helpers must enforce `os.OpenRoot`, `O_NOFOLLOW`, case-insensitive `.git` rejection, and `workspace.IsSensitivePath`. Never weaken sensitive path filters.
2. **SSRF Defense**: `envelope` HTTP clients must disable inherited proxies where required and block loopback (unless explicitly permitted by caller policy), link-local/metadata (`169.254.0.0/16`, `fd00:ec2::254`), limited broadcast (`255.255.255.255/32`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), deprecated/transition IPv6 (`::/96`, `fec0::/10`, `2002::/16`, `2001::/32`), and unsafe redirects.
3. **Secret Redaction & HTTP Status Fidelity**: `telemetry.Redactor` must keep pinned long-lived secrets separate from FIFO entries and redact runtime secrets, tokens, cookies, auth headers, and `slog.LogValuer` values before persistence or emission. `statusCapturingWriter` must pass through `1xx` informational headers (excluding `101 Switching Protocols`) without locking `wroteHeader`.
4. **Atomic Persistence & Lock Safety**: Never write credentials or state with truncating `os.WriteFile`; use `atomicfile.WriteFile0600` (temp + fsync + rename + dir sync). `AcquireDirLock` must refuse symlinks (`O_NOFOLLOW` / `ELOOP`) and non-regular files.
5. **Git Ref/Branch Safety**: Validate untrusted refs and branch names with `gitx.IsSafeRef` / `gitx.IsSafeBranchName` before invoking bounded `git` subprocesses.
6. **Backward Compatibility & Downstream Parity**:
   - Changes to `toolspec/catalog.go` or `toolspec/errors.go` are SSOT changes consumed by both `graft-server` (including `scripts/check-ssot-sync.sh` and `internal/protocol/tools.json`) and `graft-client` (including `protocol/tools.json`, `extensions/graft-web-plugin/shared/tools.js`, and `internal/tools/tools_ssot_test.go`).
   - Avoid breaking exported Go APIs without a coordinated SemVer release and downstream PRs in both `graft-server` and `graft-client`. (Latest release target: `v0.9.1`.)
7. **Design Token & UI Standards SSOT (`design-tokens/`)**:
   - `design-tokens/tokens.json` (rules in [design-tokens/STANDARDS.md](design-tokens/STANDARDS.md) and usage in [design-tokens/README.md](design-tokens/README.md)) is the cross-repo SSOT for Graft Indigo and SomLab Warm Paper palettes, typography scales, and radii.
   - Never hand-edit `design-tokens/generated/*` or downstream generated files; never hardcode hex colors inside `design-tokens/gen-tokens.mjs`. Any change to `tokens.json` must pass `go test ./design-tokens/...` and be synced via `gen-tokens.mjs --write` / `--check` across `graft-server`, `graft-client`, and `somlab-site`.

## 4. Verification Gates

```bash
just check        # ssot-check, fmt-check, vet, lint (golangci-lint), test-race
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
4. If `toolspec` changed, sync `protocol/tools.json` and plugin/extension tool catalogs in both downstream repositories.

## 6. Git Worktree & PR Workflow

- Never push directly to `main`; use isolated `git worktree` branches following `branch -> PR -> review -> merge`.
- Conventional Commits & PR titles: `<type>(<scope>): <desc> [<model-tag>]` (no leading `[PLAN-xxxx]` prefix before `<type>`).
- PR body line 1: `> **Operated by**: \`<model-tag>\``.
- Format with `gofmt -s` and keep all text files UTF-8 without BOM and `LF` line endings.
