# graft-common

Apache-2.0 Graft domain contract packages (`go 1.27.4`) for [`graft-server`](https://github.com/dervgen/graft-server) (`graft-console`) and [`graft-client`](https://github.com/dervgen/graft-client) (`graft-agent`), depending exclusively on zero-dependency [`github.com/dervgen/solum/core`](https://github.com/dervgen/solum).

> Contributor and AI agent guidelines live in [AGENTS.md](AGENTS.md).

## Packages

Generic stdlib primitives (`atomicfile`, `backoff`, `clock`, `deviceauth`, `diskfree`, `envelope`, `gitx`, `httpx`, `redact`) have been promoted to [`github.com/dervgen/solum/core`](https://github.com/dervgen/solum).

| Package | Responsibility |
|---|---|
| `configspec` | Remote agent configuration risk-tier classification (`TierRead`/`TierTighten`/`TierExpand`/`TierImmutable`), RFC 7396 merge patch application, and zero-secret validation |
| `localaudit` | Local JSONL audit recorder and query store with symlink-safe `O_NOFOLLOW` open helpers and `solum/core/redact` redaction |
| `metrics` | Prometheus metrics registry, HTTP observability middleware (`HTTPOptions.RouteNormalizer`), and Linux `/proc` process metrics |
| `nodelabels` | Graft-domain (`graft.somlab.top`) label validation and selector wrapper over `solum/core/nodelabels` |
| `toolspec` | Shared MCP tool catalog (51 core tools), RFC-0027 `dev.*` taxonomy, curated toolchain/mirror/release registries, `CapabilityPolicy`, and `ErrorCode` constants (59 codes) |
| `trace` | Session/sub-agent `Attribution`, W3C TraceContext, OTLP span export, and `slog` helpers backed by `solum/core/redact` |
| `workspace` | Workspace & Workdir/Worktree models, permission modes, sensitive-path checks, safe `os.OpenRoot`/`O_NOFOLLOW` helpers, `bwrap` masks, notes/fleet/review stores, and conflict detection |

## Verification

```bash
just check   # ssot-check, fmt-check, vet, golangci-lint, test-race
```

## Versioning & Downstream Consumers

1. Changes merge via PR to `main` and are released with SemVer tags (`vX.Y.Z`).
2. Downstream repositories pin a tagged release via `go get github.com/dervgen/graft-common@vX.Y.Z`.
3. Changes to `toolspec` must be synced with `protocol/tools.json` in `graft-server` and `graft-client` (plus extension tool lists in `graft-client`).

## License

Apache-2.0 — see [LICENSE](LICENSE).
