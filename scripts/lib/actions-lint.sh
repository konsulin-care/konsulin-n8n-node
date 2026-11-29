#!/usr/bin/env bash
# actionlint over the GitHub workflows of a work tree (`qc --actions`).
#
# Usage: actions-lint.sh <root>
#
# Lints every .github/workflows/*.yml and *.yaml under <root> with the
# actionlint on PATH (the mise pin) and fails when there is nothing to lint,
# since an empty run proves nothing. actionlint shell-checks run: scripts
# when shellcheck is on PATH; shellcheck is optional and the output says
# whether it was used.
#
# Portable to bash 3.2: no mapfile, no associative arrays.
set -euo pipefail

root=${1:?usage: actions-lint.sh <root>}
cd "$root"

if ! command -v actionlint >/dev/null 2>&1; then
  echo "actions-lint: actionlint not found (run through mise: mise run qc -- --actions)" >&2
  exit 1
fi

files=()
for file in .github/workflows/*.yml .github/workflows/*.yaml; do
  [ -f "$file" ] && files+=("$file")
done
if [ "${#files[@]}" -eq 0 ]; then
  echo "actions-lint: no workflow files under .github/workflows" >&2
  exit 1
fi

if command -v shellcheck >/dev/null 2>&1; then
  echo "actions-lint: shellcheck: $(command -v shellcheck)"
else
  echo "actions-lint: shellcheck not found: run: scripts are not shell-checked"
fi
echo "actions-lint: ${#files[@]} workflow file(s)"
actionlint -no-color "${files[@]}"
echo "actions-lint: ok"
