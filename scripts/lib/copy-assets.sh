#!/usr/bin/env bash
# Copies node and credential icons (*.svg under nodes/ and credentials/) from a
# source root into the build output, keeping their relative paths. Only
# regular files are copied: symlinks are never followed.
#
# Usage: copy-assets.sh <source-root> <out-dir>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: copy-assets.sh <source-root> <out-dir>" >&2
  exit 2
fi

src=${1%/}
out=${2%/}
count=0

for dir in nodes credentials; do
  [ -d "$src/$dir" ] || continue
  while IFS= read -r -d '' file; do
    rel=${file#"$src"/}
    mkdir -p "$out/$(dirname "$rel")"
    cp "$file" "$out/$rel"
    count=$((count + 1))
  done < <(find "$src/$dir" -type f -name '*.svg' -print0)
done

echo "copied $count icon(s)"
