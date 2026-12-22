# Design Tokens SSOT (`graft-common/design-tokens`)

Canonical single source of truth for **Graft** product family styling (unified on **Tecton Indigo**: `#4f46e5` light / `#5258e2` dark) and the **SomLab** editorial lab profile (`#f6f7f4` warm paper + `#0f766e` / `#14b8a6` deep teal).

> Authoritative cross-repo UI rules (`UI-01`..`UI-08`: zero hardcoding, token/scale contracts, same-row control pairing, cascade layers, accessibility, and automated gates) live in [STANDARDS.md](STANDARDS.md).

## Files

- `tokens.json` — canonical schema v1 tokens (`tecton_reference`, `typography`, `radii`, `spacing`, `brands.graft`, `brands.somlab`).
- `tokens_test.go` — Go unit tests validating schema completeness, Tecton reference lock, and WCAG 2.2 AA contrast (`>= 4.5:1` text/buttons, `>= 3.0:1` control borders).
- `gen-tokens.mjs` — zero-dependency Node generator emitting platform-native CSS and Go files (supports `--write` and `--check`).
- `generated/` — reference generated artifacts kept in sync inside `graft-common`.

## Sync Downstream Repositories

```bash
node design-tokens/gen-tokens.mjs --write \
  --server ../graft-server \
  --client ../graft-client \
  --site ../somlab-site
```

Verify drift without writing:

```bash
node design-tokens/gen-tokens.mjs --check \
  --server ../graft-server \
  --client ../graft-client \
  --site ../somlab-site
```
