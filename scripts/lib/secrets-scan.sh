#!/usr/bin/env bash
# gitleaks half of `qc --secrets`, run on the git repository around the
# current directory with the given config. Findings are always redacted. The
# config's path allowlist is the only exception: inline `gitleaks:allow`
# comments are disregarded and no .gitleaksignore file is read.
#
# Usage: secrets-scan.sh <config> staged             staged changes (pre-commit)
#        secrets-scan.sh <config> range <revisions>  commits in <revisions> (pre-push)
#        secrets-scan.sh <config> all                full history, then the work tree
#
# The work-tree scan covers tracked and untracked files that are not
# git-ignored (regular files only, never symlinks). They are copied to a temp
# dir first, so ignored build output and local env files are never scanned.
#
# Portable to the bash 3.2 that ships with macOS.
set -euo pipefail

usage() {
  echo "usage: secrets-scan.sh <config> staged | range <revisions> | all" >&2
  exit 2
}

fail() {
  echo "secrets-scan: $*" >&2
  exit 2
}

[ "$#" -ge 2 ] || usage
config=$1
mode=$2
[ -f "$config" ] || fail "config not found: $config"
config="$(cd "$(dirname "$config")" && pwd)/$(basename "$config")"
if ! command -v gitleaks >/dev/null 2>&1; then
  echo "secrets-scan: gitleaks is not on PATH (run through mise)" >&2
  exit 1
fi
top=$(git rev-parse --show-toplevel) || fail "not inside a git work tree"
cd "$top"
# gitleaks always reads <source>/.gitleaksignore (whatever -i says), which
# would suppress findings beyond the config's path allowlist.
if [ -e .gitleaksignore ] || [ -L .gitleaksignore ]; then
  echo "secrets-scan: .gitleaksignore is not allowed; the config's path allowlist is the only exception" >&2
  exit 1
fi

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
mkdir "$workdir/no-ignore-file" "$workdir/tree"

leaks() {
  gitleaks "$@" --config "$config" --redact --verbose --no-banner --no-color \
    --ignore-gitleaks-allow --gitleaks-ignore-path "$workdir/no-ignore-file"
}

# Revisions go to `git log` through gitleaks: plain names and ranges only,
# never options (git log --output= would write files).
check_revisions() {
  local revs=() rev
  read -r -a revs <<<"$1" || true
  [ "${#revs[@]}" -gt 0 ] || fail "invalid revisions: none given"
  for rev in "${revs[@]}"; do
    case "$rev" in
      -* | *[!A-Za-z0-9._/~^@{}-]*)
        fail "invalid revisions: only revision names and ranges are allowed"
        ;;
    esac
  done
}

# Copies the files git would offer for a commit into $workdir/tree.
snapshot_tree() {
  local list="$workdir/files" path
  if ! git ls-files -z --cached --others --exclude-standard >"$list"; then
    echo "secrets-scan: cannot list the work tree" >&2
    exit 1
  fi
  while IFS= read -r -d '' path; do
    if [ -f "$path" ] && [ ! -L "$path" ]; then
      mkdir -p "$workdir/tree/$(dirname "$path")"
      cp "$path" "$workdir/tree/$path"
    fi
  done <"$list"
}

case "$mode" in
  staged)
    [ "$#" -eq 2 ] || usage
    echo "gitleaks: staged changes"
    leaks git --pre-commit --staged .
    ;;
  range)
    [ "$#" -eq 3 ] || usage
    check_revisions "$3"
    echo "gitleaks: commits $3"
    leaks git --log-opts="$3" .
    ;;
  all)
    [ "$#" -eq 2 ] || usage
    echo "gitleaks: full history"
    leaks git .
    echo "gitleaks: working tree"
    snapshot_tree
    (cd "$workdir/tree" && leaks dir .)
    ;;
  *)
    usage
    ;;
esac
