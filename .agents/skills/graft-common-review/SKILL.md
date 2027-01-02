---
name: graft-common-review
description: "Zero-trust code review for graft-common: Apache-2.0 SSOT, single-dep lock, 54 toolspec/66 errors, workspace OpenRoot, and design-tokens."
---

# `graft-common` 零信任代码审查 (`graft-common-review`)

## 1. 继承与域技能挂载

- **基础框架**：严格继承 `review-framework`（8 维框架、严重度标准与零信任证据 SOP）。
- **核心手册前置必读**：审查前必须核对 [`docs/core-handbook.md`](../../../docs/core-handbook.md)。
- **挂载 Layer 2A 域技能**：
  - `review-backend-and-security`（零 CGO / `os.OpenRoot` `O_NOFOLLOW` / 6 凭据族 `redact` / Apache-2.0 防内网泄露）
  - `review-ui-and-design-system`（`design-tokens/tokens.json` 与 `gen-tokens.mjs` 跨四仓视觉令牌一致性）
  - `review-cross-repo-integration`（SemVer 锁步发版协议、`X-Graft-Protocol: 2026-12-21` 与下游三仓同步）

## 2. 跨仓联审矩阵

| 方向 | 关联仓库 | 对应 Review Skill | 必须触发联审的变更边界 |
|---|---|---|---|
| 上游 | `solum` | `solum-review` | 唯一依赖 `solum/core` 升级与底层脱敏/安全原语变更 |
| 下游 | `graft-server` / `graft-client` | `graft-server-review` / `graft-client-review` | `toolspec`（54 工具/66 错误码）、`protocol`（18 SSE/24 预置）、`mcpscope`（19 权限）、`redact`、`design-tokens` |
| 下游 | `graft-test` | `graft-test-review` | `graft-common` SemVer 升级与 `MODULE_PROCESS_TEST_MATRIX.md` 版本锁定 |
| 下游 | `somlab-site` | `somlab-site-review` | `design-tokens/tokens.json` 同步至 `design-tokens.json` 与 `{graft,somlab}/tokens.css` |

## 3. 本仓专属零信任检查项

### P0（阻断合入）
1. **单依赖锁与 Apache-2.0 清洁红线**：`go.mod` 是否引入除 `solum/core` 外的任何外部依赖；代码/测试/文档是否泄露 `graft-server`/`graft-client` 内部细节、私有域名或私网 IP；是否破坏 `CGO_ENABLED=0` 跨平台编译。
2. **路径穿越、标签伪造与脱敏防退化**：`workspace` 是否绕过 `os.OpenRoot`/`O_NOFOLLOW` 或对 `.git` 判定丢失大小写不敏感检查；`nodelabels` 是否放行伪造只读 `sdk-*` 标签；`redact` 是否削弱任一 6 大 Graft 凭据家族脱敏模式。
3. **设计令牌 SSOT 完整性**：是否手改生成产物或在 `gen-tokens.mjs` 中硬编码色值 hex；修改 `tokens.json` 后跨仓 `--check` 是否存在未同步漂移。

### P1（必须修复或给出强证据）
1. **SSOT 计数与锁步提醒**：变更包数（7）、工具数（54）、预置数（24）或错误码数（66）时，是否同步 `AGENTS.md`/`README.md` 并通过 `scripts/check-ssot-sync.sh`；修改 `toolspec`/`tools.json` 是否在 PR 说明中明确 SemVer Tag 与三仓锁步计划。
2. **短 ID 边界声明**：新增涉及 `wd_*`/`wt_*`（6 字节、`MaxWorkspaces=512`）的 API 或文档时，不得将其暗示为全局数据库主键。

### P2（质量与卫生）
1. `just check`（含 `fmt-check`、`vet`、`lint`、`test-race`）全绿，零未解释跳过。

## 4. 常见“假绿”陷阱

- 仅运行 `go test ./...` 而漏跑 `scripts/check-ssot-sync.sh`（错过文档精确计数或 `go.mod` 依赖漂移）或漏跑 `gen-tokens.mjs --check`。
- 在 Linux 大小写敏感文件系统上测试 `IsSensitivePath(".git")` 通过，却遗漏 `.GIT` / `.Git` 大小写变体绕过。

## 5. Tier 1 必跑验证门禁

```bash
just check
node design-tokens/gen-tokens.mjs --check --server ../graft-server --client ../graft-client --site ../somlab-site
```
