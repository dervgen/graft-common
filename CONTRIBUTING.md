# Contributing to `graft-common`

Thank you for your interest in contributing to `graft-common`! This repository provides the Apache-2.0 shared domain contract packages (`configspec`, `mcpscope`, `nodelabels`, `protocol`, `redact`, `toolspec`, `workspace`) and embedded SSOT assets (`protocol/tools.json`, `protocol/contract.json`, `protocol/design-tokens.json`) consumed by `graft-client` and `graft-server`.

## Scope & Design Principles

- **Zero external bloat**: `graft-common` depends exclusively on the Go standard library and `github.com/dervgen/solum/core`. Do not introduce heavy third-party runtime dependencies without prior maintainer discussion.
- **Single Source of Truth (SSOT)**:
  - Changes to `toolspec` (tool catalog, schemas, risk tiers, or `ErrorCode` constants) must be kept byte-synchronized with `protocol/tools.json`.
  - Changes to `design-tokens/tokens.json` must follow [design-tokens/STANDARDS.md](design-tokens/STANDARDS.md) and pass WCAG AA contrast verification.
- **Backward compatibility**: Wire structs in `protocol` and `configspec` are serialized across control plane and agent versions. Always preserve additive JSON compatibility and bump `CapVer` when negotiating new capabilities.
- **Language**: All documentation, comments, commit messages, and PR descriptions in `graft-common` must be written in English.

## Pull Request Workflow

1. **Branch from `main`**: Never push directly to `main`. Use a descriptive feature branch (e.g. `feat/protocol-capver-7`, `fix/workspace-mask-check`, `docs/contributing`).
2. **Conventional Commits**: Format commit messages and PR titles as `<type>(<scope>): <concise description>` (for example, `feat(protocol): add darwin_seatbelt sandbox tier` or `fix(workspace): tighten sensitive path filter`).
3. **File hygiene**: Use UTF-8 (no BOM) with `LF` line endings and keep diffs focused on a single concern.
4. **Tests required**: Every behavioral change or bug fix must include unit tests covering both happy paths and fail-closed error paths.

## Local Verification Gate

Run the full verification suite before opening or updating a pull request:

```bash
just check
```

`just check` runs:

- `ssot-check` — verifies embedded `protocol/tools.json` and `toolspec` parity
- `tokens-check` — verifies `design-tokens/gen-tokens.mjs --check` generated artifacts and WCAG AA contrast
- `fmt-check` — verifies `gofmt -s` formatting
- `vet` — runs `go vet ./...`
- `lint` — runs `golangci-lint` checks configured in `.golangci.yml`
- `test-race` — executes `go test -race ./...`

## Versioning & Release Policy

- Merged PRs are tagged with SemVer (`vX.Y.Z`) by maintainers.
- Downstream consumers (`graft-client`, `graft-server`, `graft-test`) pin explicit tagged releases via `go get github.com/dervgen/graft-common@vX.Y.Z`.

## Security Vulnerability Reporting & SLA

Please **do not** open public GitHub issues for suspected security vulnerabilities (such as path-traversal bypasses in `workspace`, secret-redaction leaks in `configspec`, or protocol authorization flaws).

- **How to report**: Use GitHub Private Vulnerability Reporting on the `dervgen/graft-common` repository (Security → Advisories → Report a vulnerability).
- **Response SLA**:
  - Initial acknowledgment within **48 hours**.
  - Triage and severity assessment within **5 business days**.
  - Coordinated fix and advisory publication targeted within **14 days** for critical/high issues and **30 days** for medium/low issues.

## License

By contributing to `graft-common`, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
