#!/usr/bin/env node
/**
 * Deterministic zero-dependency generator for Graft Design Token SSOT.
 *
 * Usage:
 *   node design-tokens/gen-tokens.mjs --write [--repo-root <workspace>]
 *   node design-tokens/gen-tokens.mjs --check [--repo-root <workspace>]
 *
 * Or specify explicit target directories:
 *   node design-tokens/gen-tokens.mjs --write \
 *     --server <path> --client <path> --site <path>
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const USAGE = `Usage:
  node design-tokens/gen-tokens.mjs [--check | --write] [--repo-root <workspace>]
  node design-tokens/gen-tokens.mjs [--check | --write] --server <path> --client <path> --site <path>
  node design-tokens/gen-tokens.mjs --help`;

function usageError(msg) {
  console.error(`gen-tokens: ${msg}\n${USAGE}`);
  process.exit(2);
}

function parseArgs(argv) {
  let mode = null;
  let repoRoot = null;
  let serverDir = null;
  let clientDir = null;
  let siteDir = null;

  const setDir = (flag, current, value) => {
    if (current !== null) {
      usageError(`duplicate flag: ${flag}`);
    }
    if (!value) {
      usageError(`missing value for ${flag}`);
    }
    return value;
  };

  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i];
    if (raw === "-h" || raw === "--help") {
      console.log(USAGE);
      process.exit(0);
    }
    if (raw === "--write" || raw === "--check") {
      const nextMode = raw === "--write" ? "write" : "check";
      if (mode !== null && mode !== nextMode) {
        usageError("cannot specify both --write and --check");
      }
      if (mode === nextMode) {
        usageError(`duplicate flag: ${raw}`);
      }
      mode = nextMode;
      continue;
    }

    let flag = raw;
    let inlineVal = null;
    const eqIdx = raw.indexOf("=");
    if (raw.startsWith("--") && eqIdx > 0) {
      flag = raw.slice(0, eqIdx);
      inlineVal = raw.slice(eqIdx + 1);
    }

    if (
      flag === "--repo-root" ||
      flag === "--server" ||
      flag === "--client" ||
      flag === "--site"
    ) {
      let val = inlineVal;
      if (val === null) {
        if (i + 1 >= argv.length) {
          usageError(`missing value for ${flag}`);
        }
        const next = argv[i + 1];
        if (!next || next.startsWith("-")) {
          usageError(`missing value for ${flag}`);
        }
        val = next;
        i++;
      }
      if (flag === "--repo-root") {
        repoRoot = setDir(flag, repoRoot, val);
      } else if (flag === "--server") {
        serverDir = setDir(flag, serverDir, val);
      } else if (flag === "--client") {
        clientDir = setDir(flag, clientDir, val);
      } else {
        siteDir = setDir(flag, siteDir, val);
      }
      continue;
    }

    if (raw.startsWith("-")) {
      usageError(`unknown flag: ${raw}`);
    }
    usageError(`unexpected argument: ${raw}`);
  }

  if (repoRoot !== null) {
    let stat;
    try {
      stat = fs.statSync(repoRoot);
    } catch {
      usageError(`--repo-root directory does not exist: ${repoRoot}`);
    }
    if (!stat.isDirectory()) {
      usageError(`--repo-root is not a directory: ${repoRoot}`);
    }
    serverDir ??= path.join(repoRoot, "graft-server");
    clientDir ??= path.join(repoRoot, "graft-client");
    siteDir ??= path.join(repoRoot, "somlab-site");
  }

  return {
    mode: mode ?? "check",
    serverDir,
    clientDir,
    siteDir,
  };
}

function tokenVal(obj, key, ctx) {
  const v = obj?.[key];
  if (typeof v !== "string" || v.length === 0) {
    console.error(`gen-tokens: missing required token ${ctx}.${key} in tokens.json`);
    process.exit(1);
  }
  return v;
}

const { mode, serverDir, clientDir, siteDir } = parseArgs(process.argv.slice(2));

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const tokensPath = path.join(__dirname, "tokens.json");
const tokensRaw = fs.readFileSync(tokensPath, "utf8");
const tokens = JSON.parse(tokensRaw);

const g = tokens.brands.graft;
const s = tokens.brands.somlab;
const t = tokens.typography;
const r = tokens.radii;
const sp = tokens.spacing;

function banner(commentOpen, commentClose) {
  return `${commentOpen} GENERATED FROM graft-common/design-tokens/tokens.json (schema v${tokens.schema_version}). DO NOT EDIT MANUALLY. ${commentClose}\n`;
}

function genDesktopCSS() {
  return `${banner("/*", "*/")}:root {
  --canvas-light: ${g.light.bg};
  --canvas-dark: ${g.dark.bg};
  --sidebar-light: ${g.light.sidebar};
  --sidebar-dark: ${g.dark.sidebar};
  --surface-light: ${g.light.surface};
  --surface-dark: ${g.dark.surface};
  --surface-hover-light: ${g.light.surface_hover};
  --surface-hover-dark: ${g.dark.surface_hover};
  --inset-light: ${g.light.inset};
  --inset-dark: ${g.dark.inset};

  --text-light: ${g.light.text};
  --text-dark: ${g.dark.text};
  --text-secondary-light: ${g.light.text_secondary};
  --text-secondary-dark: ${g.dark.text_secondary};
  --text-muted-light: ${g.light.text_muted};
  --text-muted-dark: ${g.dark.text_muted};

  --border-subtle-light: ${g.light.border_subtle};
  --border-subtle-dark: ${g.dark.border_subtle};
  --border-control-light: ${g.light.border_control};
  --border-control-dark: ${g.dark.border_control};

  --accent-light: ${g.light.accent};
  --accent-dark: ${g.dark.accent};
  --accent-hover-light: ${g.light.accent_hover};
  --accent-hover-dark: ${g.dark.accent_hover};
  --accent-on-light: ${g.light.accent_on};
  --accent-on-dark: ${g.dark.accent_on};
  --accent-ink-light: ${g.light.accent_ink};
  --accent-ink-dark: ${g.dark.accent_ink};
  --accent-tint-light: ${g.light.accent_subtle};
  --accent-tint-dark: ${g.dark.accent_subtle};

  --ok-ink-light: ${g.light.ok_ink};
  --ok-ink-dark: ${g.dark.ok_ink};
  --ok-tint-light: ${g.light.ok_bg};
  --ok-tint-dark: ${g.dark.ok_bg};

  --warn-ink-light: ${g.light.warn_ink};
  --warn-ink-dark: ${g.dark.warn_ink};
  --warn-tint-light: ${g.light.warn_bg};
  --warn-tint-dark: ${g.dark.warn_bg};

  --danger-ink-light: ${g.light.danger_ink};
  --danger-ink-dark: ${g.dark.danger_ink};
  --danger-solid-light: ${g.light.danger_solid};
  --danger-solid-dark: ${g.dark.danger_solid};
  --danger-on-light: ${g.light.danger_on};
  --danger-on-dark: ${g.dark.danger_on};
  --danger-tint-light: ${g.light.danger_bg};
  --danger-tint-dark: ${g.dark.danger_bg};

  --radius-xs: ${r.xs};
  --radius-sm: ${r.sm};
  --radius-md: ${r.md};
  --radius-lg: ${r.xl};
  --radius-full: ${r.full};

  --text-2xs: ${t.scale["2xs"]};
  --text-xs: ${t.scale.xs};
  --text-sm: ${t.scale.sm};
  --text-base: ${t.scale.base};
  --text-body: ${t.scale.body};
  --text-lg: ${t.scale.lg};
  --text-xl: ${t.scale.xl};

  --space-1: ${sp["1"]};
  --space-2: ${sp["2"]};
  --space-3: ${sp["3"]};
  --space-4: ${sp["4"]};
  --space-5: ${sp["5"]};
  --space-6: ${sp["6"]};
}
`;
}

function genPluginCSS() {
  return `${banner("/*", "*/")}:root {
  --bg-light: ${g.light.bg};
  --bg-dark: ${g.dark.bg};
  --surface-light: ${g.light.surface};
  --surface-dark: ${g.dark.surface};
  --surface-alt-light: ${g.light.inset};
  --surface-alt-dark: ${g.dark.surface_hover};
  --border-light: ${g.light.border_subtle};
  --border-dark: ${g.dark.border_subtle};
  --text-light: ${g.light.text};
  --text-dark: ${g.dark.text};
  --muted-light: ${g.light.text_muted};
  --muted-dark: ${g.dark.text_muted};
  --accent-light: ${g.light.accent};
  --accent-dark: ${g.dark.accent};
  --accent-on-light: ${g.light.accent_on};
  --accent-on-dark: ${g.dark.accent_on};
  --accent-ink-light: ${g.light.accent_ink};
  --accent-ink-dark: ${g.dark.accent_ink};
  --accent-bg-light: ${g.light.accent_subtle};
  --accent-bg-dark: ${g.dark.accent_subtle};
  --ok-light: ${g.light.ok_ink};
  --ok-dark: ${g.dark.ok_ink};
  --ok-bg-light: ${g.light.ok_bg};
  --ok-bg-dark: ${g.dark.ok_bg};
  --ok-border-light: ${g.light.ok_border};
  --ok-border-dark: ${g.dark.ok_border};
  --turbo-light: ${g.light.info_ink};
  --turbo-dark: ${g.dark.info_ink};
  --turbo-bg-light: ${g.light.info_bg};
  --turbo-bg-dark: ${g.dark.info_bg};
  --warn-light: ${g.light.warn_ink};
  --warn-dark: ${g.dark.warn_ink};
  --warn-bg-light: ${g.light.warn_bg};
  --warn-bg-dark: ${g.dark.warn_bg};
  --danger-light: ${g.light.danger_ink};
  --danger-dark: ${g.dark.danger_ink};
  --danger-bg-light: ${g.light.danger_bg};
  --danger-bg-dark: ${g.dark.danger_bg};

  --text-xs: ${t.scale_px.xs};
  --text-sm: ${t.scale_px.sm};
  --text-base: ${t.scale_px.base};
  --text-stat: ${t.scale_px.stat};

  --radius-xs: ${r.xs};
  --radius-sm: ${r.sm};
  --radius-md: ${r.md};
  --radius-lg: ${r.lg};
  --radius-full: ${r.full};
}
`;
}

function genSiteGraftCSS() {
  return `${banner("/*", "*/")}@layer tokens {
  :root {
    --brand-primary: ${g.rail.start};
    --brand-sky: ${g.rail.mid};
    --brand-emerald: ${g.rail.end};

    --bg: light-dark(${g.light.bg}, ${g.dark.bg});
    --bg-elevated: light-dark(${g.light.surface}, ${g.dark.surface});
    --bg-subtle: light-dark(${g.light.inset}, ${g.dark.inset});
    --text: light-dark(${g.light.text}, ${g.dark.text});
    --text-muted: light-dark(${g.light.text_secondary}, ${g.dark.text_secondary});
    --text-soft: light-dark(${g.light.text_muted}, ${g.dark.text_muted});
    --border: light-dark(${g.light.border_subtle}, ${g.dark.border_subtle});
    --border-strong: light-dark(${g.light.border_strong}, ${g.dark.border_strong});
    --border-control: light-dark(${g.light.border_control}, ${g.dark.border_control});
    --accent: light-dark(${g.light.accent}, ${g.dark.accent});
    --accent-hover: light-dark(${g.light.accent_hover}, ${g.dark.accent_hover});
    --accent-on: light-dark(${g.light.accent_on}, ${g.dark.accent_on});
    --accent-soft: light-dark(${g.light.accent_subtle}, ${g.dark.accent_subtle});
    --accent-text: light-dark(${g.light.accent_ink}, ${g.dark.accent_ink});

    --text-2xs: ${t.scale["2xs"]};
    --text-xs: ${t.scale.xs};
    --text-sm: ${t.scale.sm};
    --text-base: ${t.scale.base};
    --text-body: ${t.scale.body};
    --text-lg: ${t.scale.lg};
    --text-xl: ${t.scale.xl};

    --radius-xs: ${r.xs};
    --radius-sm: ${r.marketing.sm};
    --radius-md: ${r.marketing.md};
    --radius-lg: ${r.marketing.lg};
    --radius-full: ${r.marketing.full};
  }
}
`;
}

function genSiteSomlabCSS() {
  return `${banner("/*", "*/")}@layer tokens {
  :root {
    --bg: light-dark(${s.light.bg}, ${s.dark.bg});
    --surface: light-dark(${s.light.surface}, ${s.dark.surface});
    --surface-muted: light-dark(${s.light.inset}, ${s.dark.inset});
    --text: light-dark(${s.light.text}, ${s.dark.text});
    --text-muted: light-dark(${s.light.text_secondary}, ${s.dark.text_secondary});
    --text-soft: light-dark(${s.light.text_muted}, ${s.dark.text_muted});
    --border: light-dark(${s.light.border_subtle}, ${s.dark.border_subtle});
    --border-strong: light-dark(${s.light.border_strong}, ${s.dark.border_strong});
    --border-control: light-dark(${s.light.border_control}, ${s.dark.border_control});
    --accent: light-dark(${s.light.accent}, ${s.dark.accent});
    --accent-hover: light-dark(${s.light.accent_hover}, ${s.dark.accent_hover});
    --accent-on: light-dark(${s.light.accent_on}, ${s.dark.accent_on});
    --accent-soft: light-dark(${s.light.accent_subtle}, ${s.dark.accent_subtle});
    --accent-text: light-dark(${s.light.accent_ink}, ${s.dark.accent_ink});

    --text-2xs: ${t.scale["2xs"]};
    --text-xs: ${t.scale.xs};
    --text-sm: ${t.scale.sm};
    --text-base: ${t.scale.base};
    --text-body: ${t.scale.body};
    --text-lg: ${t.scale.lg};
    --text-xl: ${t.scale.xl};

    --radius-xs: ${r.xs};
    --radius-sm: ${r.marketing.sm};
    --radius-md: ${r.marketing.md};
    --radius-lg: ${r.marketing.lg};
    --radius-full: ${r.marketing.full};
  }
}
`;
}

function genGoOOBTokens() {
  const darkBorderSubtle = tokenVal(g.dark, "border_subtle_alpha", "brands.graft.dark");
  const darkShadow = tokenVal(g.dark, "shadow_elevated", "brands.graft.dark");
  const lightBorderSubtle = tokenVal(g.light, "border_subtle_alpha", "brands.graft.light");
  const lightShadow = tokenVal(g.light, "shadow_elevated", "brands.graft.light");
  return `// Code generated from graft-common/design-tokens/tokens.json (schema v${tokens.schema_version}). DO NOT EDIT.

package agenthub

const oobThemeVarsCSS = \`:root{color-scheme:dark light;--bg:${g.dark.bg};--surface:${g.dark.surface};--inset:${g.dark.inset};--border:${g.dark.border_strong};--border-subtle:${darkBorderSubtle};--text:${g.dark.text};--text-muted:${g.dark.text_muted};--text-sec:${g.dark.text_secondary};--accent:${g.dark.accent};--accent-hover:${g.dark.accent_hover};--accent-text:${g.dark.accent_on};--accent-ink:${g.dark.accent_ink};--badge-bg:${g.dark.accent_subtle};--btn-sec:${g.dark.surface_hover};--btn-sec-hover:${g.dark.surface_active};--ok-bg:${g.dark.ok_bg};--ok-border:${g.dark.ok_border};--ok-text:${g.dark.ok_ink};--warn-bg:${g.dark.warn_bg};--warn-border:${g.dark.warn_border};--warn-text:${g.dark.warn_ink};--err-bg:${g.dark.danger_bg};--err-border:${g.dark.danger_border};--err-text:${g.dark.danger_ink};--shadow:${darkShadow}}
@media (prefers-color-scheme:light){:root{--bg:${g.light.bg};--surface:${g.light.surface};--inset:${g.light.inset};--border:${g.light.border_strong};--border-subtle:${lightBorderSubtle};--text:${g.light.text};--text-muted:${g.light.text_muted};--text-sec:${g.light.text_secondary};--accent:${g.light.accent};--accent-hover:${g.light.accent_hover};--accent-text:${g.light.accent_on};--accent-ink:${g.light.accent_ink};--badge-bg:${g.light.accent_subtle};--btn-sec:${g.light.surface_hover};--btn-sec-hover:${g.light.surface_active};--ok-bg:${g.light.ok_bg};--ok-border:${g.light.ok_border};--ok-text:${g.light.ok_ink};--warn-bg:${g.light.warn_bg};--warn-border:${g.light.warn_border};--warn-text:${g.light.warn_ink};--err-bg:${g.light.danger_bg};--err-border:${g.light.danger_border};--err-text:${g.light.danger_ink};--shadow:${lightShadow}}}\`
`;
}

function genGoOAuthTokens() {
  const darkBorderSubtle = tokenVal(g.dark, "border_subtle_alpha", "brands.graft.dark");
  const darkShadow = tokenVal(g.dark, "shadow_elevated", "brands.graft.dark");
  const lightBorderSubtle = tokenVal(g.light, "border_subtle_alpha", "brands.graft.light");
  const lightShadow = tokenVal(g.light, "shadow_elevated", "brands.graft.light");
  return `// Code generated from graft-common/design-tokens/tokens.json (schema v${tokens.schema_version}). DO NOT EDIT.

package auth

const oauthThemeVarsCSS = \`:root{color-scheme:dark light;--bg:${g.dark.bg};--surface:${g.dark.surface};--inset:${g.dark.inset};--border:${g.dark.border_strong};--border-subtle:${darkBorderSubtle};--text:${g.dark.text};--text-muted:${g.dark.text_muted};--text-sec:${g.dark.text_secondary};--accent:${g.dark.accent};--accent-hover:${g.dark.accent_hover};--accent-text:${g.dark.accent_on};--accent-ink:${g.dark.accent_ink};--badge-bg:${g.dark.accent_subtle};--btn-sec:${g.dark.surface_hover};--btn-sec-hover:${g.dark.surface_active};--id-bg:${g.dark.ok_bg};--id-border:${g.dark.ok_border};--id-text:${g.dark.ok_ink};--err-bg:${g.dark.danger_bg};--err-border:${g.dark.danger_border};--err-text:${g.dark.danger_ink};--shadow:${darkShadow}}
@media (prefers-color-scheme:light){:root{--bg:${g.light.bg};--surface:${g.light.surface};--inset:${g.light.inset};--border:${g.light.border_strong};--border-subtle:${lightBorderSubtle};--text:${g.light.text};--text-muted:${g.light.text_muted};--text-sec:${g.light.text_secondary};--accent:${g.light.accent};--accent-hover:${g.light.accent_hover};--accent-text:${g.light.accent_on};--accent-ink:${g.light.accent_ink};--badge-bg:${g.light.accent_subtle};--btn-sec:${g.light.surface_hover};--btn-sec-hover:${g.light.surface_active};--id-bg:${g.light.ok_bg};--id-border:${g.light.ok_border};--id-text:${g.light.ok_ink};--err-bg:${g.light.danger_bg};--err-border:${g.light.danger_border};--err-text:${g.light.danger_ink};--shadow:${lightShadow}}}\`
`;
}

const outputs = [];
// Local generated reference outputs inside graft-common
outputs.push([path.join(__dirname, "../protocol/design-tokens.json"), tokensRaw]);
outputs.push([path.join(__dirname, "generated/desktop-tokens.css"), genDesktopCSS()]);
outputs.push([path.join(__dirname, "generated/plugin-tokens.css"), genPluginCSS()]);
outputs.push([path.join(__dirname, "generated/site-graft-tokens.css"), genSiteGraftCSS()]);
outputs.push([path.join(__dirname, "generated/site-somlab-tokens.css"), genSiteSomlabCSS()]);
outputs.push([path.join(__dirname, "generated/agenthub/oob_tokens_gen.go"), genGoOOBTokens()]);
outputs.push([path.join(__dirname, "generated/auth/oauth_tokens_gen.go"), genGoOAuthTokens()]);

if (serverDir) {
  outputs.push([path.join(serverDir, "internal/agenthub/oob_tokens_gen.go"), genGoOOBTokens()]);
  outputs.push([path.join(serverDir, "internal/auth/oauth_tokens_gen.go"), genGoOAuthTokens()]);
}
if (clientDir) {
  outputs.push([path.join(clientDir, "desktop/src/tokens.generated.css"), genDesktopCSS()]);
  outputs.push([path.join(clientDir, "extensions/graft-web-plugin/sidepanel/tokens.generated.css"), genPluginCSS()]);
}
if (siteDir) {
  outputs.push([path.join(siteDir, "design-tokens.json"), tokensRaw]);
  outputs.push([path.join(siteDir, "graft/tokens.css"), genSiteGraftCSS()]);
  outputs.push([path.join(siteDir, "somlab/tokens.css"), genSiteSomlabCSS()]);
}

let drift = 0;
for (const [dest, content] of outputs) {
  const normalized = content.replace(/\r\n/g, "\n");
  if (mode === "write") {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, normalized, "utf8");
    console.log(`WROTE ${dest}`);
  } else {
    if (!fs.existsSync(dest)) {
      console.error(`MISSING ${dest}`);
      drift++;
      continue;
    }
    const existing = fs.readFileSync(dest, "utf8").replace(/\r\n/g, "\n");
    if (existing !== normalized) {
      console.error(`DRIFT ${dest}`);
      drift++;
    } else {
      console.log(`OK ${dest}`);
    }
  }
}

if (drift > 0) {
  process.exit(1);
}
console.log(`gen-tokens ${mode} OK (${outputs.length} files).`);
