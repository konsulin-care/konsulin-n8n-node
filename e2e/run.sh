#!/usr/bin/env bash
# Real-n8n smoke test, run by `mise run qc -- --e2e` after `--build`.
#
# Packs the package exactly as npm would publish it, compiles the driver
# (e2e/*.ts with the mock gateway it uses) and runs it against the n8n
# image pinned by digest in e2e/n8n-image.txt. Every key, certificate and
# encryption key is generated for this run; the temp directory, the
# containers and the volume are removed on exit, also on failure or Ctrl-C.
#
# Usage: bash e2e/run.sh preflight   only check that Docker is reachable
#        bash e2e/run.sh             run the smoke test (needs a built dist/)
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$REPO_ROOT"

die() {
  echo "e2e: $*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || die "docker is not installed"
# `docker version` needs one round trip to the daemon; unlike `docker info`
# it does not first start every CLI plugin binary to read its metadata,
# which can take seconds on a cold, busy machine.
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 ||
  die "the Docker daemon is not reachable"
[ "${1:-}" = preflight ] && exit 0

command -v openssl >/dev/null 2>&1 || die "openssl is not installed"
[ -f dist/nodes/KonsulinTrigger/KonsulinTrigger.node.js ] ||
  die "dist/ is missing: run 'mise run qc -- --build' first"

IMAGE=$(tr -d '[:space:]' <e2e/n8n-image.txt)
RUN_ID="konsulin-e2e-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/konsulin-e2e.XXXXXX")

cleanup() {
  local ids
  ids=$(docker ps -aq --filter "label=konsulin-e2e=$RUN_ID" 2>/dev/null || true)
  if [ -n "$ids" ]; then
    # shellcheck disable=SC2086 # one container id per word
    docker rm -f $ids >/dev/null 2>&1 || true
  fi
  docker volume rm -f "$RUN_ID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "e2e: image $IMAGE"
npm pack --silent --pack-destination "$WORK" >/dev/null
mkdir -p "$WORK/package"
tar -xzf "$WORK"/konsulin-n8n-nodes-konsulin-*.tgz -C "$WORK/package" --strip-components=1
tsc -p e2e/tsconfig.json --outDir "$WORK/build"
node "$WORK/build/e2e/main.js" \
  --repo "$REPO_ROOT" --work "$WORK" --image "$IMAGE" --run-id "$RUN_ID"
