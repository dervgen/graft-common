#!/usr/bin/env bash
set -euo pipefail

# Verifies zero-dependency boundary and SSOT counts/names in Go source match AGENTS.md and README.md.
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

if grep -Eq '^\s*require\b' go.mod; then
  echo "Zero-dependency violation: go.mod must not contain any require directives" >&2
  fail=1
fi

mapfile -t pkg_dirs < <(
  find . -mindepth 2 -maxdepth 2 -type f -name '*.go' ! -name '*_test.go' \
    | sed 's|^\./||; s|/.*||' \
    | LC_ALL=C sort -u
)
pkg_count="${#pkg_dirs[@]}"

tool_count="$(python3 - "toolspec/catalog.go" <<'PY'
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
src = re.sub(r'func Legacy\w+Catalog\(\)[\s\S]*?\n\}', '', src)
print(len(re.findall(r'^\s*Name:\s*"', src, re.M)))
PY
)"
err_count="$(grep -Ec '^\s*ErrCode[A-Za-z0-9_]+\s+ErrorCode\s*=' toolspec/errors.go)"

check_contains "AGENTS.md" "Package Layout (${pkg_count} Packages)" "AGENTS package count"
check_contains "AGENTS.md" "**${tool_count} core tools**" "AGENTS tool count"
check_contains "AGENTS.md" "**${err_count} \`ErrorCode\` constants**" "AGENTS ErrorCode count"
check_contains "README.md" "(${tool_count} core tools)" "README tool count"
check_contains "README.md" "(${err_count} codes)" "README ErrorCode count"

for pkg in "${pkg_dirs[@]}"; do
  check_contains "AGENTS.md" "| \`${pkg}\` |" "AGENTS package ${pkg}"
  check_contains "README.md" "| \`${pkg}\` |" "README package ${pkg}"
done

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "ssot-check OK: packages=${pkg_count} tools=${tool_count} error_codes=${err_count}"
