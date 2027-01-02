---
title: "graft-common 核心架构与工程手册"
description: "Graft 家族 Apache-2.0 公共契约库、单依赖锁、54 工具/66 错误码、workspace OpenRoot 与跨仓 design-tokens SSOT 手册。"
type: reference
status: active
owner: dervgen-architecture
plan: PLAN-0430
repo: graft-common
related_repos: [solum, graft-server, graft-client, graft-test, somlab-site]
---

# `graft-common` 核心架构与工程手册 (`core-handbook`)

> 本手册沉淀 `graft-common`（Layer 1，Apache-2.0 开源公共契约与设计令牌库，Go `1.27.5` `CGO_ENABLED=0`）的核心概念、铁律规则、隐含约定与端到端核心流程，作为 Graft 家族联调与 `graft-common-review` 零信任审查的单一事实来源（SSOT）。

## 1. 核心概念

- **生态定位与单向依赖锚点**：`graft-common` 是整个 Graft 家族（`graft-server`、`graft-client`、`graft-test`、`somlab-site`）共享的协议、工具契约、脱敏、工作区路径安全与 UI 设计令牌单一事实来源（Apache-2.0 公开开源，跨平台 `CGO_ENABLED=0`）。
- **7 大 Go 核心包**：
  - `configspec`：配置结构与校验规约。
  - `mcpscope`：19 个规范 MCP 权限范围与单调收敛计算模型。
  - `nodelabels`：`graft.somlab.top/*` 标签体系与只读系统保留标签 `sdk-*` 校验。
  - `protocol`：协议头 `X-Graft-Protocol: 2026-12-21`、18 种 SSE 事件类型与 24 个内置客户端预置规范。
  - `redact`：覆盖 6 个 Graft 专有凭据家族的双侧脱敏引擎。
  - `toolspec`：54 个核心 MCP 工具规范定义与 66 个结构化 `ErrorCode`。
  - `workspace`：基于 `os.OpenRoot` / `O_NOFOLLOW` 防符号链接逃逸与 `IsSensitivePath` 敏感路径判定。
- **跨仓库 UI 设计令牌 SSOT**：`design-tokens/tokens.json` 搭配 `design-tokens/gen-tokens.mjs` 生成器，统一同步生成 `graft-server`、`graft-client` 与 `somlab-site` 的设计令牌产物。
- **非职责边界**：
  - **仅允许依赖 `solum/core`**（零其他外部第三方 Go 依赖）。
  - 严禁包含任何对 `graft-server`、`graft-client`、内部 DervGen 私有域名或真实私有 IP 的引用。

## 2. 核心规则

- **单依赖锁与 Apache-2.0 洁净度**：`scripts/check-ssot-sync.sh` 强制校验 `go.mod` 仅保留 `solum/core` 单一外部依赖，且代码、注释、测试与文档严格满足 Apache-2.0 公开发行清洁度（零内网域名/IP/私密凭据）。
- **跨平台无 CGO 铁律**：所有 7 个包必须在 `CGO_ENABLED=0` 下无条件跨平台（Linux/macOS/Windows）编译通过。
- **设计令牌单一生成源红线**：严禁手工编辑任何由 `gen-tokens.mjs` 生成的令牌 CSS/JSON 文件，且严禁在 `gen-tokens.mjs` 脚本逻辑中硬编码色值十六进制（所有色值必须源自 `design-tokens/tokens.json`）。
- **标签与路径安全底线**：严格拒绝客户端伪造只读 `sdk-*` 节点标签；`workspace.IsSensitivePath` 必须以大小写不敏感方式拦截 `.git` 等敏感路径，杜绝在大小写不敏感文件系统（macOS/Windows）绕过。

## 3. 隐含约定

- **文档计数与代码强同步**：`scripts/check-ssot-sync.sh` 会自动解析 Go 源码并比对 `AGENTS.md` / `README.md` 中的精确数量（当前：`7` 个包、`54` 个工具、`24` 个预置、`66` 个错误码）；修改任何枚举或注册表而未同步文档计数会导致门禁失败。
- **契约变更锁步发版协议**：修改 `toolspec` 或 `tools.json` 属于跨仓协议变更，**必须打 SemVer Tag** 并锁步升级 `graft-server`、`graft-client` 与 `graft-test`（`graft-test` 甚至通过单测强锁其矩阵文档版本号与 `go.mod` 中的 `graft-common` 版本一致）。
- **本地单机短 ID 语义边界**：`wd_*` / `wt_*` 6 字节标识符仅用于单机本地工作区索引（上限 `MaxWorkspaces = 512`），碰撞空间不足以全局唯一，**严禁将其直接用作服务端分布式数据库主键**。

## 4. 核心流程

1. **工具/错误码/权限范围契约演进流程**：
   - 更新 `toolspec` / `protocol` / `mcpscope` / `redact` -> 同步更新 `AGENTS.md` 与 `README.md` 中的精确计数 -> 运行 `just check`（含 `ssot-check`、`tokens-check`、`fmt-check`、`vet`、`lint`、`test-race`）-> 合入后打 SemVer Tag 并通知 `graft-server`/`graft-client`/`graft-test` 锁步升版。
2. **设计令牌跨仓同步流程**：
   - 修改 `design-tokens/tokens.json` -> 通过 `design-tokens/gen-tokens.mjs` 统一生成目标文件 -> 执行 `node design-tokens/gen-tokens.mjs --check --server ../graft-server --client ../graft-client --site ../somlab-site` 确认四仓零漂移。

## 5. 关联 Review 与权威入口

- 本仓审查技能：[`.agents/skills/graft-common-review/SKILL.md`](../.agents/skills/graft-common-review/SKILL.md)
- 上游依赖：`solum`（`solum-review`，唯一允许的外部依赖 `solum/core`）
- 下游锁步消费：`graft-server`（`graft-server-review`）、`graft-client`（`graft-client-review`）、`graft-test`（`graft-test-review`）、`somlab-site`（`somlab-site-review`）
- 仓内权威文档：[`AGENTS.md`](../AGENTS.md) · [`README.md`](../README.md)
