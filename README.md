# graft-common

Zero-dependency (Go stdlib only, `go 1.27.4`) shared foundation packages for [`graft-server`](https://github.com/dervgen/graft-server) (`graft-console`) and [`graft-client`](https://github.com/dervgen/graft-client) (`graft-agent`), licensed under Apache-2.0.

> Contributor and AI agent guidelines live in [AGENTS.md](AGENTS.md).

## Packages

| Package | Responsibility |
|---|---|
| `atomicfile` | `0600` atomic file writes, symlink-safe reads, and Unix `DirLock`/`SyncDir` (`!unix` provides no-op `SyncDir`/`AcquireDirLock` stubs and `Lstat`+`Open` fallback) |
| `backoff` | Overflow-safe exponential backoff with capped symmetric jitter, `Reset()`, and context-aware `Wait()` |
| `clock` | Minimal `Clock`/`Timer`/`Ticker` interface with `Real()` and deterministic `Fake` clock |
| `deviceauth` | RFC 8628-style Device Code generation/validation, SHA-256 token hashing, HTTPS/loopback URL checks, structured `APIError`/`IsFatalAuthError`, `Client` (`Start`/`Poll`/`Revoke`), and `WriteDeviceError` |
| `diskfree` | Cross-platform available filesystem byte probing (`AvailableBytes`) using stdlib syscalls only |
| `envelope` | HKDF-SHA256 + AES-256-GCM credential envelopes, key rotation helpers, and SSRF-hardened HTTP client |
| `gitx` | Bounded `git` subprocess helpers (`core.hooksPath=/dev/null`), `IsSafeRef`/`IsSafeBranchName` validators, and process-group cleanup |
| `httpx` | Unified JSON response/error helpers and base-path normalization |
| `telemetry` | Secret redaction, structured logging, W3C TraceContext, Prometheus metrics, OTLP span export, HTTP middleware (`HTTPOptions.RouteNormalizer`), and local audit recorder/query store |
| `toolspec` | Shared MCP tool catalog (29 core tools), `CapabilityPolicy`, and `ErrorCode` constants (34 codes) |
| `workspace` | Workspace models, permission modes, sensitive-path checks, safe `os.OpenRoot`/`O_NOFOLLOW` helpers, `bwrap` masks, notes/fleet/review stores, and conflict detection |

## Verification

```bash
just check   # fmt-check, vet, golangci-lint, test-race
```

## Versioning & Downstream Consumers

1. Changes merge via PR to `main` and are released with SemVer tags (`vX.Y.Z`).
2. Downstream repositories pin a tagged release via `go get github.com/dervgen/graft-common@vX.Y.Z`.
3. Changes to `toolspec` must be synced with `protocol/tools.json` in `graft-server` and `graft-client` (plus extension tool lists in `graft-client`).

## License

Apache-2.0 — see [LICENSE](LICENSE).
