#!/usr/bin/env bash
# Quality gate for n8n-nodes-konsulin: the single entry point that developers,
# lefthook and CI all call (`mise run qc --<check>`).
#
# Checks run in a fixed order and the first failure stops the run. No flags
# runs the nine default checks; --actions and --e2e only run when asked for.
# See `mise run qc -- --help` (mise keeps a bare --help for itself).
#
# Portable to the bash 3.2 that ships with macOS: no associative arrays,
# no mapfile.
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$REPO_ROOT"

ORDER="format lint typecheck lines secrets audit test build pack actions e2e"
DEFAULT_CHECKS="format lint typecheck lines secrets audit test build pack"

usage() {
  cat <<'EOF'
Usage: mise run qc [flags]
       mise run qc -- [flags]       (what hooks and CI use: mise never reads them)
       mise run qc -- --help        (bash scripts/qc.sh [flags] works too)

Runs the selected checks in a fixed order and stops at the first failure.
No flags runs the nine default checks.

Default checks:
  --format     Prettier check (staged scope: staged files Prettier supports)
  --lint       ESLint with zero warnings (staged scope: staged .ts/.mts/.mjs)
  --typecheck  tsc --noEmit over the whole project
  --lines      at most 300 lines per tracked text file (staged scope: staged
               blobs); package-lock.json and test/vectors/ are exempt
  --secrets    gitleaks (staged changes, pushed commits, or full history plus
               work tree; always redacted) and the forbidden-content check
  --audit      npm audit over the full tree, failing on high or critical
               advisories not covered by an audit-allowlist.json entry matching
               the reported paths and the installed versions they cover
  --test       vitest run with coverage thresholds
  --build      clean dist/, compile tsconfig.build.json, copy icons
  --pack       npm pack into a temp dir: only dist/ (.js, .svg), package.json,
               README.md, LICENSE; no dependencies or lifecycle scripts.
               Needs a built dist/ (run --build first; it never builds)

Opt-in checks (never part of the default set):
  --actions    actionlint over every .github/workflows/*.yml|*.yaml (any
               scope); uses shellcheck when it is on PATH, never requires it
  --e2e        builds, then runs the real-n8n smoke test in Docker (e2e/run.sh)
               against the image pinned by digest in e2e/n8n-image.txt

Other:
  --help       show this help

Environment:
  QC_SCOPE=staged|all  file scope for --format, --lint, --lines and --secrets.
                       Default: staged when LEFTHOOK or GIT_INDEX_FILE is set
                       (git sets it for pre-commit), else all.
  QC_PUSH_RANGE=<revs> --secrets scans only these commits with gitleaks, e.g.
                       <remote-sha>..<local-sha> (forbidden content: all files)
  QC_PUSH_STDIN=1      --secrets derives QC_PUSH_RANGE from git's pre-push ref
                       list on stdin (lefthook pre-push); empty = full history
EOF
}

die() {
  echo "qc: $*" >&2
  exit 1
}

# --- Flags ---------------------------------------------------------------

SELECTED=" "
for arg in "$@"; do
  case "$arg" in
    --help | -h)
      usage
      exit 0
      ;;
    --format | --lint | --typecheck | --lines | --secrets | --audit | --test | --build | --pack | --actions | --e2e)
      SELECTED="$SELECTED${arg#--} "
      ;;
    *)
      echo "qc: unknown flag: $arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done
[ "$SELECTED" = " " ] && SELECTED=" $DEFAULT_CHECKS "

# --- Scope ---------------------------------------------------------------

if [ -z "${QC_SCOPE:-}" ]; then
  if [ -n "${LEFTHOOK:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then
    QC_SCOPE=staged
  else
    QC_SCOPE=all
  fi
fi
case "$QC_SCOPE" in
  staged | all) ;;
  *)
    echo "qc: QC_SCOPE must be 'staged' or 'all', got '$QC_SCOPE'" >&2
    usage >&2
    exit 2
    ;;
esac

# --- Helpers -------------------------------------------------------------

# Tools come from the locked devDependencies, never from a global install.
export PATH="$REPO_ROOT/node_modules/.bin:$PATH"

require_deps() {
  [ -d node_modules ] || die "node_modules is missing: run 'mise run deps' first"
}

# Reads NUL-separated staged paths (added, copied, modified, renamed; never
# deleted) matching the given pathspecs into the STAGED array, each prefixed
# with ./ so no path can be mistaken for an option. Fails closed when git
# cannot list the index.
STAGED=()
collect_staged() {
  STAGED=()
  local list path
  list=$(mktemp)
  if ! git diff --cached --name-only --diff-filter=d -z -- "$@" >"$list"; then
    rm -f "$list"
    die "cannot list staged files"
  fi
  while IFS= read -r -d '' path; do
    STAGED+=("./$path")
  done <"$list"
  rm -f "$list"
}

# True when lib/, nodes/ or credentials/ hold at least one non-test .ts file.
has_build_sources() {
  local dir
  for dir in lib nodes credentials; do
    [ -d "$dir" ] || continue
    if [ -n "$(find "$dir" -type f -name '*.ts' ! -name '*.test.ts' -print -quit)" ]; then
      return 0
    fi
  done
  return 1
}

# Runs a check program (scripts/checks/*.mts) with Node's type stripping,
# which is on by default from Node 22.18; older Node needs the flag.
run_check() {
  local flags=""
  if [ "$(node -p 'Boolean(process.features.typescript)')" != true ]; then
    flags="--experimental-strip-types --disable-warning=ExperimentalWarning"
  fi
  # shellcheck disable=SC2086 # flags is intentionally split into words
  node $flags scripts/checks/run.mts "$@"
}

# --- Checks --------------------------------------------------------------

check_format() {
  require_deps
  if [ "$QC_SCOPE" = all ]; then
    prettier --check .
    return
  fi
  collect_staged
  if [ "${#STAGED[@]}" -eq 0 ]; then
    echo "no staged files to check"
    return
  fi
  echo "${#STAGED[@]} staged file(s)"
  prettier --check --ignore-unknown --no-error-on-unmatched-pattern "${STAGED[@]}"
}

check_lint() {
  require_deps
  if [ "$QC_SCOPE" = all ]; then
    eslint --max-warnings=0 .
    return
  fi
  collect_staged '*.ts' '*.mts' '*.mjs'
  if [ "${#STAGED[@]}" -eq 0 ]; then
    echo "no staged files to lint"
    return
  fi
  echo "${#STAGED[@]} staged file(s)"
  eslint --max-warnings=0 --no-warn-ignored "${STAGED[@]}"
}

check_typecheck() {
  require_deps
  tsc --noEmit -p tsconfig.json
}

check_audit() {
  require_deps
  run_check audit
}

check_test() {
  require_deps
  vitest run --coverage
}

check_build() {
  require_deps
  rm -rf dist
  if has_build_sources; then
    tsc -p tsconfig.build.json
  else
    echo "no sources under lib/, nodes/ or credentials/ yet: nothing to compile"
    mkdir -p dist
  fi
  bash scripts/lib/copy-assets.sh . dist
}

check_lines() {
  run_check lines --scope "$QC_SCOPE"
}

check_pack() {
  run_check pack
}

# gitleaks over the pushed commits (QC_PUSH_RANGE, or derived from the
# pre-push stdin), the staged changes, or full history plus work tree; then
# the forbidden-content check over the staged blobs or every tracked file.
check_secrets() {
  local range=${QC_PUSH_RANGE:-}
  if [ -z "$range" ] && [ "${QC_PUSH_STDIN:-}" = 1 ]; then
    range=$(bash scripts/lib/push-range.sh) || die "cannot read the pre-push ref list"
  fi
  if [ -n "$range" ]; then
    bash scripts/lib/secrets-scan.sh .gitleaks.toml range "$range"
    run_check forbidden-content --scope all
  elif [ "$QC_SCOPE" = staged ]; then
    bash scripts/lib/secrets-scan.sh .gitleaks.toml staged
    run_check forbidden-content --scope staged
  else
    bash scripts/lib/secrets-scan.sh .gitleaks.toml all
    run_check forbidden-content --scope all
  fi
}

check_actions() {
  bash scripts/lib/actions-lint.sh .
}

check_e2e() {
  require_deps
  bash e2e/run.sh preflight
  check_build
  bash e2e/run.sh
}

# --- Run -----------------------------------------------------------------

CURRENT=""
on_exit() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -n "$CURRENT" ]; then
    echo "qc: FAILED: $CURRENT (exit $status)" >&2
  fi
}
trap on_exit EXIT

echo "qc: scope: $QC_SCOPE"
RAN=""
for check in $ORDER; do
  case "$SELECTED" in
    *" $check "*) ;;
    *) continue ;;
  esac
  CURRENT=$check
  echo "==> $check"
  "check_$check"
  RAN="$RAN $check"
done
CURRENT=""
echo "qc: passed:$RAN"
