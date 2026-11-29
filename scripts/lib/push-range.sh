#!/usr/bin/env bash
# Turns the ref list git gives a pre-push hook on stdin, one
# "<local ref> <local sha> <remote ref> <remote sha>" line per ref, into the
# revisions `qc --secrets` scans with gitleaks (QC_PUSH_RANGE).
#
# Output, on one line: "<remote sha>..<local sha>" per updated ref; or only
# the local commits (their full history) as soon as one ref is new to the
# remote or its remote commit is unknown here. Nothing at all when there is
# nothing to go on (no input, a terminal, deletions only): the caller then
# scans the full history.
#
# Portable to the bash 3.2 that ships with macOS.
set -euo pipefail

malformed() {
  echo "push-range: malformed pre-push line" >&2
  exit 2
}

is_sha() {
  case "$1" in
    "" | *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 40 ] || [ "${#1}" -eq 64 ]
}

is_zero() {
  case "$1" in
    *[!0]*) return 1 ;;
  esac
}

[ -t 0 ] && exit 0

ranges=""
tips=""
full=0
while read -r local_ref local_sha remote_ref remote_sha extra || [ -n "${local_ref:-}" ]; do
  [ -n "$local_ref" ] || continue
  { [ -n "$remote_ref" ] && [ -z "$extra" ]; } || malformed
  { is_sha "$local_sha" && is_sha "$remote_sha"; } || malformed
  # Deleting a remote ref pushes no commits.
  is_zero "$local_sha" && continue
  tips="$tips $local_sha"
  if is_zero "$remote_sha" || ! git cat-file -e "$remote_sha^{commit}" 2>/dev/null; then
    full=1
  else
    ranges="$ranges $remote_sha..$local_sha"
  fi
done

if [ -n "$tips" ]; then
  if [ "$full" -eq 1 ]; then
    echo "${tips# }"
  else
    echo "${ranges# }"
  fi
fi
