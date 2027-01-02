#!/usr/bin/env bash
set -euo pipefail

# Verifies dependency boundary (solum/core only) and SSOT counts/names in Go source match AGENTS.md and README.md.
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root_dir}"

fail=0
check_contains() {
  local file="$1"
  local pattern="$2"
  local label="$3"
  if ! grep -Fq -- "${pattern}" "${file}"; then
    echo "SSOT mismatch in ${file} (${label}): expected to find '${pattern}'" >&2
    fail=1
  fi
}

bad_reqs="$(python3 - "go.mod" <<'PY'
import sys
src = open(sys.argv[1], encoding="utf-8").read()
in_block = False
bad = []
for raw in src.splitlines():
    line = raw.split("//", 1)[0].strip()
    if not line:
        continue
    if line.startswith("require ("):
        in_block = True
        continue
    if in_block:
        if line == ")":
            in_block = False
            continue
        mod = line.split()[0]
        if mod != "github.com/dervgen/solum/core":
            bad.append(mod)
    elif line.startswith("require "):
        parts = line.split()
        if len(parts) >= 2 and parts[1] != "github.com/dervgen/solum/core":
            bad.append(parts[1])
print("\n".join(bad))
PY
)"
if [[ -n "${bad_reqs}" ]]; then
  echo "Dependency boundary violation: go.mod may only require github.com/dervgen/solum/core; found:" >&2
  echo "${bad_reqs}" >&2
  fail=1
fi

pkg_dirs=()
while IFS= read -r pkg; do
  [[ -n "${pkg}" ]] && pkg_dirs+=("${pkg}")
done < <(
  find . -mindepth 2 -maxdepth 2 -type f -name '*.go' ! -name '*_test.go' \
    | sed 's|^\./||; s|/.*||' \
    | LC_ALL=C sort -u
)
pkg_count="${#pkg_dirs[@]}"

tool_count="$(python3 - <<'PY'
import glob, json, re
total = 0
for p in sorted(glob.glob("toolspec/catalog*.go")):
    if p.endswith("_test.go") or p.endswith("_policy.go"):
        continue
    src = open(p, encoding="utf-8").read()
    src = re.sub(r'func Legacy\w+Catalog\(\)[\s\S]*?\n\}', '', src)
    total += len(re.findall(r'^\s*Name:\s*"', src, re.M))
doc = json.load(open("protocol/tools.json", encoding="utf-8"))
json_count = sum(1 for t in doc.get("active_tools", []) if t.get("scope") == "agent")
if total != json_count:
    raise SystemExit(f"tool count mismatch: toolspec/catalog*.go={total} vs protocol/tools.json={json_count}")
print(total)
PY
)"
preset_count="$(python3 - "protocol/curated_presets.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
print(len(doc.get("presets", [])))
PY
)"
err_count="$(grep -Ec '^\s*ErrCode[A-Za-z0-9_]+\s+ErrorCode\s*=' toolspec/errors.go)"

check_contains "AGENTS.md" "Package Layout (${pkg_count} Packages)" "AGENTS package count"
check_contains "AGENTS.md" "**${tool_count} core tools**" "AGENTS tool count"
check_contains "AGENTS.md" "**${err_count} \`ErrorCode\` constants**" "AGENTS ErrorCode count"
check_contains "README.md" "(${tool_count} core tools)" "README tool count"
check_contains "README.md" "(${err_count} codes)" "README ErrorCode count"
check_contains "docs/core-handbook.md" "${pkg_count} 大 Go 核心包" "core-handbook package count"
check_contains "docs/core-handbook.md" "${tool_count} 个核心 MCP 工具" "core-handbook tool count"
check_contains "docs/core-handbook.md" "${preset_count} 个内置客户端预置" "core-handbook preset count"
check_contains "docs/core-handbook.md" "${err_count} 个结构化 \`ErrorCode\`" "core-handbook ErrorCode count"

for pkg in "${pkg_dirs[@]}"; do
  check_contains "AGENTS.md" "| \`${pkg}\` |" "AGENTS package ${pkg}"
  check_contains "README.md" "| \`${pkg}\` |" "README package ${pkg}"
done

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "ssot-check OK: packages=${pkg_count} tools=${tool_count} presets=${preset_count} error_codes=${err_count}"
