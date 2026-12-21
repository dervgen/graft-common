# graft-common

Zero-dependency (Go stdlib only) shared foundation packages for `graft-server` and `graft-client`, licensed under Apache-2.0.

## Packages

- `atomicfile` — `0600` atomic file writes, symlink-safe reads, and Unix `DirLock`/`SyncDir` (`!unix` provides no-op `SyncDir`/`AcquireDirLock` stubs and `Lstat`+`Open` fallback)
- `envelope` — HKDF-SHA256 + AES-256-GCM credential envelopes and SSRF-hardened HTTP client
- `gitx` — bounded `git` subprocess helpers, `IsSafeRef`/`IsSafeBranchName` validators, and process-group cleanup
- `httpx` — unified JSON response/error helpers and base-path normalization
- `telemetry` — redaction, structured logging, W3C TraceContext, Prometheus metrics, OTLP span export, and local audit recorder/query store (supports injectable `HTTPOptions.RouteNormalizer`)
- `toolspec` — shared MCP tool catalog (29 core tools) and `ErrorCode` constants (34 codes)
- `workspace` — workspace models, permission modes, notes/fleet/review stores, conflict detection, and safe file/process helpers

## Verification

```bash
just check
```
