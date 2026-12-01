#!/usr/bin/env bash
# PostToolUse hook for Edit and Write. Formats the edited Go file, then lints
# its package. Exit 2 shows the problems to Claude; exit 0 reports nothing.
set -euo pipefail

command -v jq >/dev/null 2>&1 || exit 0
file="$(jq -r '.tool_input.file_path // empty' 2>/dev/null || true)"

root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
[[ -n "$file" && "$file" == *.go && -f "$file" ]] || exit 0
[[ "$file" == "$root"/* && "$file" != */testdata/* ]] || exit 0
cd "$root"
[[ -f go.mod ]] || exit 0

dir="$(dirname "$file")"
if [[ "$dir" == "$root" ]]; then
  pkg="."
else
  pkg="./${dir#"$root"/}"
fi

lint="$root/bin/tools/golangci-lint"
if [[ -x "$lint" ]]; then
  "$lint" fmt "$file" >/dev/null 2>&1 || true
  check=("$lint" run "$pkg")
else
  check=(go vet "$pkg")
fi

# gofmt also catches syntax errors; after golangci-lint fmt it changes nothing.
if ! fmt_out="$(gofmt -l -w "$file" 2>&1)"; then
  printf 'gofmt could not parse %s:\n%s\n' "$file" "$fmt_out" >&2
  exit 2
fi

if ! out="$("${check[@]}" 2>&1)"; then
  printf '%s %s reported problems in %s:\n%s\n' "${check[0]##*/}" "${check[1]}" "$pkg" \
    "$(printf '%s\n' "$out" | tail -n 40)" >&2
  exit 2
fi
exit 0
