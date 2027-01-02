---
type: Architecture
title: "graft-common 架构设计文档 (Layer 1 · Graft 家族 Apache-2.0 公共契约与设计令牌库)"
description: "Graft 家族 Apache-2.0 公共协议契约、7 大纯无 CGO Go 包、54 工具/66 错误码、工作区 OpenRoot 防护与跨仓设计令牌 SSOT 的统一四支柱架构文档。"
tags: [architecture, graft-common, layer1, go, mcp, design-tokens, apache-2.0]
status: active
last_revised: 2027-01-02
stale_after: 2027-07-02T00:00:00Z
related_repos: [graft-common, solum, graft-server, graft-client, graft-test, somlab-site]
---

# `graft-common` 架构设计文档（Layer 1 · Graft 家族公共契约与设计令牌库）

> **定位**：Graft 家族（`graft-server` / `graft-client` / `graft-test` / `somlab-site`）共享的 **Apache-2.0 开源公共契约与 UI 设计令牌唯一真值源（SSOT）**，基于 Go `1.27.4` 与 `CGO_ENABLED=0` 跨平台构建。
> **核心手册**：[`docs/core-handbook.md`](docs/core-handbook.md) · **专属 Review 技能**：[`.agents/skills/graft-common-review/SKILL.md`](.agents/skills/graft-common-review/SKILL.md)

---

## 1. 顶层设计 (Top-Level Design)

`graft-common` 作为 Graft 家族唯一的单向依赖锚点，严格锁定 **单外部依赖（仅 `solum/core`）** 与 **Apache-2.0 公开发行清洁度**：零反向依赖 `graft-server`/`graft-client`，零内部私有域名或私网 IP，同时通过 `design-tokens/gen-tokens.mjs` 驱动跨 4 仓 UI 设计令牌机械同步。

```text
Upstream  : solum/core (唯一允许的外部 Go 依赖 · 零其他三方库)
               │
               ▼
Layer 1   : graft-common (Apache-2.0 · Go 1.27.4 · CGO_ENABLED=0)
              ├── 7 大 Go 包     : configspec / mcpscope / nodelabels / protocol / redact / toolspec / workspace
              └── 令牌生成中枢   : design-tokens/tokens.json + gen-tokens.mjs
               │
               ▼
Consumers : graft-server / graft-client / graft-test / somlab-site (SemVer Tag 锁步升级)
```

---

## 2. 核心概念 (Core Concepts)

| 核心概念 | 权威载体 | 全局统一语义与边界 |
|---|---|---|
| **54 工具与 66 结构化错误码** | `toolspec/` | Graft 全家族共享的 54 项语义 MCP 工具规范、参数 Schema 与 66 个机器可判读 `ErrorCode`。 |
| **19 权限范围与单调交集** | `mcpscope/` | 权限单调收敛模型，供服务端 6 层权限收缩与客户端校验共用。 |
| **6 族双侧凭据脱敏引擎** | `redact/` | 在 `solum/core/redact` 之上扩展覆盖 6 个 Graft 专有凭据族，供两端出入口强制双侧脱敏。 |
| **符号链接与大小写安全路径** | `workspace/` | 基于 `os.OpenRoot` / `O_NOFOLLOW` 阻断逃逸，并通过大小写不敏感 `IsSensitivePath` 拦截 `.git` 等敏感路径。 |

---

## 3. 核心模块 (Core Modules)

| 目录 / 包 | 关键内容 | 核心职责 |
|---|---|---|
| **`configspec/` & `protocol/`** | 配置规约 · `X-Graft-Protocol: 2026-12-21` · 18 SSE 事件 · 24 客户端预置 | 统一前后端/端云线协议常量、事件类型与预置目录规范。 |
| **`toolspec/` & `mcpscope/`** | 54 MCP 工具 · 66 `ErrorCode` · 19 `mcpscope` | 工具定义、错误契约与单调权限交集计算。 |
| **`nodelabels/` & `redact/` & `workspace/`** | `graft.somlab.top/*` / 只读 `sdk-*` · 6 族脱敏 · `OpenRoot` / `IsSensitivePath` | 系统标签只读防伪造、双侧脱敏与跨平台工作区路径隔离。 |
| **`design-tokens/` & `scripts/`** | `tokens.json` · `gen-tokens.mjs` · `check-ssot-sync.sh` | 跨 4 仓设计令牌单源生成与文档/代码精确计数强校验。 |

---

## 4. 关键约定与工程红线 (Conventions & Invariants)

1. **单依赖锁与 Apache-2.0 洁净度**：`scripts/check-ssot-sync.sh` 强制校验 `go.mod` 仅依赖 `solum/core`；代码、注释与文档严禁含私有内网域名/IP/密钥；所有 7 包必须在 `CGO_ENABLED=0` 下通过 Linux/macOS/Windows 交叉编译。
2. **文档精确计数强校验与 SemVer 锁步**：修改 `toolspec`/`protocol`/`mcpscope` 须同步 `AGENTS.md`/`README.md` 精确计数（`7` 包 / `54` 工具 / `24` 预置 / `66` 错误码），并打 SemVer Tag 锁步升级 `graft-server`、`graft-client` 与 `graft-test`。
3. **短 ID 语义边界与令牌禁止手改**：`wd_*`/`wt_*` 6 字节标识符仅限单机索引（`MaxWorkspaces = 512`），严禁作为服务端分布式主键；严禁手工编辑由 `gen-tokens.mjs` 生成的 CSS/JSON 或在脚本中硬编码十六进制色值。
4. **门禁与 Review 入口**：提交前必跑 `just check`（`ssot-check` + `tokens-check` + `fmt-check` + `vet` + `lint` + `test-race`）与跨仓 `gen-tokens.mjs --check`；详见 [`docs/core-handbook.md`](docs/core-handbook.md) 与 [`.agents/skills/graft-common-review/SKILL.md`](.agents/skills/graft-common-review/SKILL.md)。
