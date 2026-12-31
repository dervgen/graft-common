# graft-common

Apache-2.0 Graft domain contract packages (`go 1.27.4`) for [`graft-server`](https://github.com/dervgen/graft-server) (`graft-console`) and [`graft-client`](https://github.com/dervgen/graft-client) (`graft-agent`), depending exclusively on zero-dependency [`github.com/dervgen/solum/core`](https://github.com/dervgen/solum).

> Contributor guidelines live in [CONTRIBUTING.md](CONTRIBUTING.md); AI agent rules live in [AGENTS.md](AGENTS.md).

## Packages

Generic stdlib primitives (`atomicfile`, `audit`, `backoff`, `clock`, `deviceauth`, `diskfree`, `envelope`, `gitx`, `httpx`, `metrics`, `redact`, `trace`) have been promoted to [`github.com/dervgen/solum/core`](https://github.com/dervgen/solum).

| Package | Responsibility |
|---|---|
| `configspec` | Remote agent configuration risk-tier classification (`TierRead`/`TierTighten`/`TierExpand`/`TierImmutable`), RFC 7396 merge patch application, and zero-secret validation |
| `mcpscope` | Canonical 19-scope MCP permission catalog, 54+ tool and dual-mode action mappings, OAuth scope parsing, and per-agent MCP scope policy helpers (default all allowed) |
| `nodelabels` | Graft-domain (`graft.somlab.top`) label validation, read-only `sdk-{xcode,android,flutter,msbuild}` probe keys, and selector wrapper over `solum/core/nodelabels` |
| `protocol` | Shared Console <-> Agent <-> Plugin wire contracts (`AgentSummary`, `AgentHeartbeatRequest`, `UpdateStatusSummary`, `ActionDescriptor`, `PluginToolSummary`, SSE/WebRTC framing, and embedded `tools.json` / `curated_presets.json` / `contract.json` / `design-tokens.json` SSOT) |
| `redact` | Graft-domain secret redaction wrapper over `solum/core/redact` registering all 6 Graft token/cookie patterns (`gcs_`, `gagt1_`/`gplg1_`/`gkey1_`, `grft1.`, `grftr1_`, `code_`/`rdt_`, `graft_oidc_sess=`/`graft_oidc_tx=`) |
| `toolspec` | Shared MCP tool catalog (54 core tools) incl. RFC-0035 cross-platform build/test & 7 OS/App Store `package_publish` ecosystems, Top-16 `OutputSchema` definitions, RFC-0027 `dev.*` taxonomy, curated toolchain/mirror/release registries, `CapabilityPolicy`, and `ErrorCode` constants (66 codes) |
| `workspace` | Workspace & Workdir/Worktree models, permission modes, sensitive-path checks, safe `os.OpenRoot`/`O_NOFOLLOW` helpers, `bwrap` masks, notes/fleet/review stores, and conflict detection |

## Verification

```bash
just check   # ssot-check, tokens-check, fmt-check, vet, golangci-lint, test-race
```

## Versioning & Downstream Consumers

1. Changes merge via PR to `main` and are released with SemVer tags (`vX.Y.Z`; see GitHub Releases).
2. Downstream repositories pin a tagged release via `go get github.com/dervgen/graft-common@vX.Y.Z`.
3. `graft-common/protocol/tools.json` and `graft-common/protocol/design-tokens.json` are embedded SSOT artifacts consumed directly from the Go module; changes to `toolspec` must stay in sync with `graft-common/protocol/tools.json` and extension tool lists in `graft-client`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
