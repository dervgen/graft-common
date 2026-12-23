# Graft & SomLab 统一 UI 工程规范（UI Standards SSOT）

> 本文档是 `graft` 产品家族（`graft-common`、`graft-server`、`graft-client`）与 `somlab-site` 静态站点的跨仓权威 UI 工程准则。核心原则：**禁止硬编码视觉值，禁止造未定义的样式类或裸 HTML；所有表面必须消费单一设计令牌源（SSOT）与已定义的组件原语。**

## 1. 规则总览（稳定 Rule-ID）

| Rule-ID | 强制等级 | 核心要求 |
|---|---|---|
| `UI-01` | 强制 | 单一事实源（`graft-common/design-tokens/tokens.json`）：严禁手改生成物或生成器硬编码色值 |
| `UI-02` | 强制 | 零硬编码：业务代码严禁裸 hex/`rgb()`/`rgba()`、散落字号/圆角、内联 `style` 与未定义 CSS 类 |
| `UI-03` | 强制 | 令牌与比例尺契约：统一使用已定义的 `--tk-*` / `--*` 变量、字号阶梯、圆角阶梯与四档字重 |
| `UI-04` | 强制 | 同行控件与组件配套：同行高度、圆角、字号、图标间距一致；筛选 Chip 与动作栏开关职责分离 |
| `UI-05` | 强制 | CSS 层叠与加载顺序：覆写组件库必须位于正确 `@layer`；令牌样式表必须在应用样式表之前加载 |
| `UI-06` | 强制 | 服务端直出 HTML 统一壳：严禁裸 `fmt.Fprintf` 无样式错误页/表单页，必须走统一模板与 CSP |
| `UI-07` | 强制 | 无障碍、响应式与首帧质量：WCAG 2.2 AA 对比度、粗指针热区、`forced-colors`、`prefers-reduced-motion` 与首帧同步解码 |
| `UI-08` | 强制 | 自动化门禁闭环：修改任一 UI 或令牌前，必须通过跨仓漂移检查与对应端单测/E2E |

## 2. `UI-01` 设计令牌单一事实源（SSOT）

1. **唯一权威源**：`graft-common/design-tokens/tokens.json`（Schema v1）。
   - **Graft 产品家族**（`graft-server` 控制台与 OOB/OAuth 页、`graft-client` 桌面端与 Chrome 扩展、`somlab-site/graft`）：统一锁定 **Tecton Indigo**（Light `#4f46e5` / Hover `#4338ca` / Pressed `#3730a3` / Subtle `#eef0ff` / Ink `#4338ca` / On `#ffffff`；Dark `#5258e2` / Hover `#4349cc` / Pressed `#3730a3` / Subtle `#20234d` / Ink `#8e96ff` / On `#ffffff`）。
   - **SomLab 官网**（`somlab-site/somlab`）：通过 `brands.somlab` 保留编辑室暖纸与深青身份（Warm Paper `#f6f7f4` / Deep Teal `#0f766e` light & `#14b8a6` dark）。
2. **禁止手动编辑生成物**：下列文件一律由 `node design-tokens/gen-tokens.mjs --write` 生成，发现需求变更必须先改 `tokens.json`，再同步下游仓库：
   - `graft-common/design-tokens/generated/*`
   - `graft-server/internal/protocol/design-tokens.json`、`internal/agenthub/oob_tokens_gen.go`、`internal/auth/oauth_tokens_gen.go`
   - `graft-client/protocol/design-tokens.json`、`desktop/src/tokens.generated.css`、`extensions/graft-web-plugin/sidepanel/tokens.generated.css`
   - `somlab-site/design-tokens.json`、`graft/tokens.css`、`somlab/tokens.css`
3. **生成器零硬编码**：`gen-tokens.mjs` 自身不得硬编码色值（例如按钮按压/悬停态须引用 `tokens.json` 中的 `surface_active` 等语义字段）。

## 3. `UI-02` 零硬编码与禁用模式

| 类别 | 严禁写法（Forbidden） | 强制写法（Required） |
|---|---|---|
| 颜色（Console SPA） | `graft-server/web` 的 CSS/TSX 中出现 `#...`、`rgb()`、`rgba()` | 仅使用 Tecton `--tk-color-*` 语义令牌；正文/标签禁把填充色 `--tk-color-accent` 当文字色（改用 `--tk-color-accent-ink`） |
| 颜色（Desktop / Plugin / Site） | 业务规则中直接写品牌色或遗留 Cobalt（`#2563eb`/`#3b82f6`/`#1d4ed8`/`#60a5fa`） | 消费生成的 `--accent*` / `--bg*` / `--text*` / `--border*` CSS 变量 |
| 内联样式 | React `style={{ ... }}`（`strictInlineStyles: true`）或 HTML `style="..."` | 使用已定义 CSS 类或 Tecton 组件 props |
| 未定义类名 | `className="foo"` 但样式表中不存在 `.foo`（含三元/模板字面量） | 仅引用已定义类；桌面端由 `desktop/test/css-classes.test.mjs` 强制校验 |
| 字号 / 圆角 | 分数像素字号（`10.5px`/`11.5px`/`12.5px`/`13.5px`）或零散圆角（如 `99px`、无依据 `6px`/`7px`） | 使用 `--tk-text-*` / `--text-*` 与 `--tk-radius-*` / `--radius-*` 阶梯（药丸一律 `--radius-full`） |
| 阴影覆写 | 在业务页面手写 `box-shadow` 像素组合覆盖卡片/按钮 | 复用组件默认海拔或令牌阴影变量 |
| 品牌图标例外 | 仅改单处 SVG 或仅改 PNG 造成图标与主题脱节 | 仅品牌图标（`graft-icon*.svg` / `graft-mark-*.svg` / `somlab-mark.svg` / PNG / ICO）豁免色值规则，须遵循下文“图标表面分层契约”并成组更新 |

> `graft-client/desktop` 允许保留用户可选的命名调色板（`[data-palette="teal"]` 等），但默认调色板必须为 `"indigo"` 且基础色值必须消费 `tokens.generated.css`。

## 4. `UI-03` 标准比例尺与字重契约

1. **字体栈**：统一使用原生系统 UI sans（含中文回退 `PingFang SC` / `Hiragino Sans GB` / `Microsoft YaHei` / `Noto Sans CJK SC`）与系统 monospace；禁止外链 Google Fonts 或第三方 CDN 字体。
2. **字号阶梯**（定义于 `tokens.json`）：
   - `rem` 阶梯（`somlab-site` `tokens.css` 与 `desktop/src/tokens.generated.css` 均已导出；`graft-server/web` 使用 Tecton `--tk-text-*`）：`--text-2xs` (`0.6875rem`)、`--text-xs` (`0.75rem`)、`--text-sm` (`0.8125rem`)、`--text-base` (`0.875rem`)、`--text-body` (`0.9375rem`)、`--text-lg` (`1.0625rem`)、`--text-xl` (`1.25rem`)。大于 `1.25rem` 的标题/价格展示字号允许使用 `clamp()` 或 `@layer tokens` 语义展示变量。
   - 紧凑 `px` 阶梯（Chrome Side Panel）：`--text-xs` (`11px`)、`--text-sm` (`12px`)、`--text-base` (`13px`)、`--text-stat` (`15px`)。
3. **字重限制**：全局仅允许 `400`、`500`、`600`、`700` 四档；禁止 `650`、`760` 等非标准中间字重。
4. **圆角阶梯**：
   - 应用界面（Console / Desktop / Plugin / OOB）：`xs: 4px`、`sm: 6px`、`md: 8px`、`lg: 10px`、`xl: 12px`、`2xl: 16px`、`full: 999px`。
   - 营销/公开页（`somlab-site`）：`marketing.sm: 8px`、`md: 12px`、`lg: 16px`、`full: 999px`（所有按钮、Tab、复制按钮、菜单项统一 `--radius-sm`）。

## 5. `UI-04` 同行控件与组件配套规范

1. **同行高度与风格对齐**：同一水平行（页面右上角 `.page-actions`、筛选/工具栏、兑换码输入行、对话框底部动作区）内的按钮、输入框、下拉框和开关必须对齐：
   - 可见高度差 `<= 2px`；禁止在同一操作栏混用 `sm` 与默认尺寸按钮，禁止在动作栏混放药丸形 `.graft-tag-chip`。
   - **筛选 Chip 与动作开关分离**：`.graft-tag-chip` 仅用于筛选条件行；动作栏里的切换按钮（如 `Auto-refresh`、`Live Sync`）统一使用 Tecton `<Button size="sm" variant="outline" className="graft-action-toggle" aria-pressed={...}>`。
2. **纯图标按钮**：必须配对 `graft-icon-target`（或组件库 `<IconButton>`）确保正方形热区，并提供本地化 `aria-label`（与 `title` 一致）。
3. **按钮图标间距**：`graft-server/web` 统一使用 `mr-1.5 size-3.5`（禁止裸 `mr-1` 与 `mr-1.5` 混用）；原生 CSS 端统一用 `gap` 而非手写单侧 margin。
4. **反嵌套卡片（Anti-Nesting）**：禁止在带四边边框/阴影的卡片（如 `<SettingsSection>` / `.card`）内部再包一层同级卡片或 `<DataTable>`；改用水平 `1px` 分割线或并列卡片。
5. **弹性网格防孤儿卡**：多卡列表禁止写死固定列数导致新增卡片时出现孤儿尾行，优先使用 `repeat(auto-fit, minmax(..., 1fr))`。
6. **短标识防断行**：行内产品/CLI 标识（如 `graft-agent`）若不允许在窄容器内折断，必须显式添加 `.nowrap`。

## 6. `UI-05` CSS 层叠与加载顺序

1. **`graft-server/web`**：`@layer tecton-tokens, theme, base, tecton-components, components, app, utilities;`。凡覆写 Tecton `<Button>`（其尺寸/颜色工具类位于 `@layer utilities`）的自定义选择器（如 `.graft-action-toggle[aria-pressed="true"]`、`.graft-destructive-btn`），**必须**写在 `src/index.css` 的 `@layer utilities` 内，严禁放在 `@layer app`（`graft-primitives.css`）导致被静默覆盖。
2. **`graft-client/extensions/graft-web-plugin`**：`panel.html` 必须先加载 `tokens.generated.css` 再加载 `panel.css`；`.chip-btn` 必须显式重置自身属性并与裸 `button {}` 选择器解耦；严禁内联脚本或内联 `style`（遵循 MV3 `style-src 'self'` CSP）。
3. **`somlab-site`**：`graft/` 与 `somlab/` 严格 docroot 隔离（严禁 `../` 跨站引用 CSS）；所有 HTML 必须先加载 `/tokens.css` 再加载 `/styles.css`；`styles.css` 严禁重定义/遮蔽 `--accent`、`--bg` 等 SSOT 变量。

## 7. `UI-06` 服务端直出 HTML 统一壳

1. `graft-server/internal/agenthub/` 下所有带外（OOB）HTML 页面（审批 GET/POST、密钥录入、成功/错误响应）必须通过 `renderOOBPage`（`oob_html.go` + 生成的 `oob_tokens_gen.go`）输出，并应用 `setStrictOOBHeaders` CSP 与 `html.EscapeString` 转义。
2. `graft-server/internal/auth/` 下 OAuth 授权/错误页必须消费 `oauthThemeVarsCSS`（生成的 `oauth_tokens_gen.go`）。
3. 严禁新增裸 `fmt.Fprintf(w, "<html>...")` 或未转义 HTML 拼接；移动端按钮必须设置 `white-space: normal; overflow-wrap: anywhere;` 防止长标签撑破视口。

## 8. `UI-07` 无障碍、响应式与首帧质量

1. **WCAG 2.2 AA 对比度**：正文与按钮文字（含 hover 态）对比度 `>= 4.5:1`；交互控件边框（`border_control`）对表面对比度 `>= 3.0:1`。由 `design-tokens/tokens_test.go` 及各端令牌单测自动锁定。
2. **粗指针热区（`@media (pointer: coarse)`）**：必须覆盖 `.btn`、`.btn--sm`、复选框/开关标签（`.check-control`、`.check-row`、`.master-toggle`）、输入框、下拉框及页头操作按钮：
   - `somlab-site`：`min-block-size: 44px`
   - `graft-client/desktop` 与 `graft-server` OOB：`min-block-size: 2.75rem`（`44px`）
   - `graft-web-plugin`：`min-block-size: 40px`（侧边栏紧凑场景）
3. **双色与辅助模式**：必须支持 `color-scheme: light dark`、清晰 `:focus-visible`（`2px` 轮廓）、`prefers-reduced-motion: reduce` 与 `forced-colors: active`。
4. **首帧稳定性**：首屏页头品牌 Logo `<img>` 须标注 `decoding="sync" fetchpriority="high"`，防止异步解码导致首帧空白框。

## 9. 品牌图标分层契约与设计取舍（Icon Surface Contract）

不同展示表面对底色、裁切与协议的支持差异很大，因此**禁止用同一套“带圆角底板”或“纯透明”图标通吃所有场景**。四仓统一按以下三层契约维护品牌图标资产：

| 层级 | 适用表面 | 形态与底板策略 | 设计取舍（Trade-off） | 目标资产（Canonical） |
|---|---|---|---|---|
| **Tier 1：站内品牌标 & 标签页 Favicon** | 官网页头/页脚/登录卡、Console 侧边栏/登录页、Desktop 侧边栏、浏览器标签页 `favicon` | **透明底、无圆角矩形底板**（仅保留核心图形；`graft` 为蓝→青→翠六边形环+翠绿节点+四棱面菱形） | 站内容器与标签页本身已有背景和边框，再套圆角方块会造成“框中套框”的视觉噪音；核心渐变在浅/深双色表面上均具足够对比度。 | `graft-mark-transparent.svg`、`favicon.svg`、`favicon.ico`（16/32/48 透明 PNG-ICO）；`somlab`：`somlab-mark.svg`、`favicon.svg` |
| **Tier 2：连接器 / OAuth / 外部卡片缩略图** | **Gemini Connected Apps**、MCP `serverInfo.icons`、OAuth `logo_uri`、Schema.org `SoftwareApplication.image`、外部连接器列表 | **透明四角 + 圆角矩形底板**，浅/深双主题成对提供（Light `#ffffff` 底 + `#cbd5e1` 描边；Dark `#0f172a` 底 + `#334155` 描边）；**PNG 优先、SVG 为辅** | 第三方宿主背景色不可控且常做小尺寸裁切，圆角底板能保证边界稳定与辨识度；许多外部代理/宿主会过滤 SVG 或受 `CSP: sandbox` 影响，因此以 512×512 PNG 作为主入口。**禁止**使用不透明纯白直角方块（如遗留 `gemini-connector-light-512.png`）。 | `graft-icon-light.png`（512）、`graft-icon.png`（512）、`graft-icon-light.svg`、待补齐 `graft-icon.svg`（深色圆角 SVG；**禁止**在 `serverInfo.icons` 中用透明 `/favicon.svg` 顶替） |
| **Tier 3：OS / 平台级应用图标** | iOS `apple-touch-icon`、PWA `manifest.webmanifest`、Desktop 应用图标、Chrome 扩展图标、系统托盘 | - `apple-touch-icon`：**不透明全出血方底**（`#0f172a`）<br>- PWA / 桌面 / 扩展：**深色圆角矩形底板**<br>- 托盘：遵循 OS 模板图标（透明单色/双色） | iOS 会自动裁切 squircle，透明角会被强制填黑，故必须铺满不透明方底；桌面/扩展/启动器需要实体轮廓对抗任意壁纸。 | `apple-touch-icon.png`（180）、`icon-192.png`、`icon-512.png`、`desktop/assets/icon.*`、`icons/icon-{16,48,128}.png`、`tray-*` |

**跨仓工程约束（与第三方抓取兼容）**：

1. **Google Favicon 爬虫兼容**：官方不将 SVG 列为搜索/Favicon 爬虫首选格式，公开站点须同时声明方形 PNG `<link rel="icon" type="image/png" sizes="48x48" ...>`（或 96/192 等 48 的整数倍）及 `favicon.ico`；部署静态资源时不得输出 `Last-Modified: Thu, 01 Jan 1970 00:00:00 GMT`，以免干扰爬虫与代理缓存校验。
2. **MCP `serverInfo.icons` 兼容性**：`image/png` 必须排在 `image/svg+xml` 之前；若宿主严格匹配 `theme` 或跳过 SVG，成对 PNG（`graft-icon-light.png` / `graft-icon.png`）仍能稳定兜底。
3. **功能性图标徽章边界**：卡片内小图标容器（如 `.feature-card__icon`、`.domain-card__icon` 的浅色底块）属于 UI 语义徽章，独立于品牌图标分层，不纳入 Tier 1/2/3 的强制底板规则。
4. **单源同步**：后续改造应保证 `somlab-site`、`graft-server`、`graft-client` 共享的 `graft-icon*.png` / `graft-icon*.svg` / `graft-mark-transparent.svg` / `favicon.*` 字节级一致（消除当前 `graft-icon.png` 哈希漂移），并清理遗留直角白底 `gemini-connector-light-512.png`。

## 10. `UI-08` 自动化验证门禁

提交任何涉及令牌、CSS、组件或 HTML 的 PR 前，必须按影响范围通过以下门禁：

| 范围 | 必跑命令 | 校验内容 |
|---|---|---|
| 跨仓令牌漂移 | `node graft-common/design-tokens/gen-tokens.mjs --check --server ../graft-server --client ../graft-client --site ../somlab-site` | 全部 15 个同步/生成文件零漂移 |
| `graft-common` | `go test ./design-tokens/...` | Schema 完整性、Tecton 参考锁、WCAG AA 对比度 |
| `graft-server` (Go) | `go test ./internal/agenthub/... ./internal/auth/...` | `TestDesignTokensSSOTParity` + `TestSecretSetupPagesUseUnifiedOOBLayout` |
| `graft-server` (Web) | `cd web && pnpm run typecheck && pnpm run lint && pnpm run test` | `strictInlineStyles`、零裸 hex、`design-tokens.test.ts`、`tecton-ui-compliance.test.tsx` |
| `graft-client` (Desktop) | `just desktop-check` | `check-no-tecton.mjs`、lint/typecheck、`css-classes.test.mjs`、`design-tokens.test.mjs`、build |
| `graft-client` (Plugin) | `just ext-check` | `design-tokens.test.mjs`、工具漂移与 MV3 `validate.mjs` |
| `somlab-site` | `node --test tests/pre-release-check.mjs && node tests/e2e-browser.mjs` | 令牌/对比度/零 Cobalt/docroot 隔离、全 6 页浅深色与移动端粗指针真实渲染 |
| 文件卫生 | 全仓检查 | UTF-8 无 BOM、`LF` 换行、Markdown 相对链接有效 |

> **当前合规基线（四仓已清零规则级硬编码）**：
> - `graft-server`（`web/`、`oob_html.go`、`oauth_dcr_authorize.go`）与 `graft-client/extensions/graft-web-plugin`：零裸色、零非令牌字号/圆角、零内联样式。
> - `graft-client/desktop/src/styles.css`：命名调色板 `[data-palette=...]` 仅在自定义属性内定义色值；规则级零裸 hex、正文/UI 字号全部走 `--text-*`、微圆角统一走 `--radius-xs`（仅保留 3 处 `> 1.25rem` 的展示标题字号）。
> - `somlab-site`：`graft/styles.css` 与 `somlab/styles.css` 规则级零裸 hex、微圆角与展示字号全部收敛至 `@layer tokens`；全部 6 个 HTML 页首屏 Logo `<img>` 均已标注 `decoding="sync" fetchpriority="high"` 并由 `tests/pre-release-check.mjs` 自动锁定。
