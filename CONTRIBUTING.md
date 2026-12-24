# Contributing

This package handles keys and signed traffic, so the rules below are strict.
Hooks, CI and code review enforce them.

## Ground rules

- **Contract only.** Implement only the published wire contract: the gateway
  API documentation and the public `gateway-sdk-go` release this package
  targets (see the [decision record](docs/decision-record.md)). Never copy,
  vendor, submodule or clone gateway source code into this repository, and
  never use gateway credentials (keys, tokens or accounts on a real gateway) in
  development, tests or CI. Tests run against the in-repo contract mock with
  keys generated at runtime.
- **Safe to read.** Every committed file must be safe for an attacker to read:
  no keys outside `test/vectors/`, no tokens, no internal hostnames, party ids
  or prices. Use the placeholders `https://gateway.example.com`,
  `pty-test-provider`, `pty-test-caller`, `pty-test-other` and `svc-test`.
- **Fail closed.** Every change keeps the invariants in
  [SECURITY.md](SECURITY.md).

## Setup

1. Install [mise](https://mise.jdx.dev). It pins Node.js, lefthook, gitleaks
   and actionlint (`.mise.toml`).
2. `mise run deps` installs the locked devDependencies without lifecycle
   scripts.
3. `mise run hooks` installs the lefthook pre-commit and pre-push hooks. Run it
   before your first commit.

## The quality gate

`mise run qc` is the single gate, and hooks and CI call nothing else. Without
flags it runs the nine default checks (format, lint, typecheck, lines, secrets,
audit, test, build, pack). Pass flags after `--`, for example
`mise run qc -- --test`; `mise run qc -- --help` lists them all.

- pre-commit: format, lint, typecheck, lines and secrets on the staged files.
- pre-push: test, secrets, audit, build and pack.
- CI (`.github/workflows/pr-check.yml`): all nine checks over the whole tree
  and full history, the Node.js compatibility matrix, the real-n8n smoke test
  (`mise run qc -- --e2e`), actionlint and dependency review.

`mise run qc -- --e2e` needs Docker and openssl. It runs the n8n image pinned by
digest in `e2e/n8n-image.txt` (Renovate proposes bumps; review them like any
dependency), generates every key and certificate for the run, and removes its
containers, volume and temp directory afterwards. Run it before a pull request
that touches the nodes, `lib/`, the examples or `e2e/`.

Never use `--no-verify` for a commit that touches `*.ts`, `package.json`,
`package-lock.json` or `.github/`. When a hook fails, fix the cause.

## Test-driven development

Every behaviour starts with a failing test:

1. **Red**: write the test, run it and see it fail for the right reason.
2. **Green**: write the minimum code that makes it pass.
3. **Refactor** with the tests green.

The test and the code land in the same commit. Configuration, workflows and
documents that cannot be unit-tested get a policy test under `test/policy/`.
Tests sit next to their source as `*.test.ts`.

## Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org) (`feat:`,
  `fix:`, `test:`, `docs:`, `build:`, `ci:`, `chore:`, `refactor:`), a subject
  under 72 characters and a body that says what changed and why.
- Signed commits only (SSH or GPG); branch protection rejects unsigned ones.
- Every pull request needs green checks and a code owner approval
  ([branch protection](docs/branch-protection.md)).

## Dependencies

- No runtime dependencies: `dependencies`, `optionalDependencies` and bundled
  dependencies stay absent. Shipped code imports only `node:crypto`,
  `n8n-workflow` and relative modules.
- devDependencies are pinned to exact versions, locked in `package-lock.json`
  and installed with `--ignore-scripts`. A new devDependency needs a written
  justification in its pull request and an entry in the allowlist of
  `test/policy/package-policy.test.ts`.
- Renovate opens the dependency pull requests: non-major updates grouped, a
  7-day minimum release age, actions pinned by digest. They never automerge.
  Review each one like any other change (changelog, lockfile diff, new
  transitive packages); branch protection enforces that review.
- npm audit exceptions live in `audit-allowlist.json`: dev-only, justified
  with a VEX not-affected code, and scoped to the dependency paths npm reports
  and the installed versions they cover, so any change to the tree invalidates
  them. The `dependency-review` job's `allow-ghsas` mirrors its entries exactly
  (a policy test enforces it).

## Test vectors

Vector-only key material from the public SDK and the RFCs lives only under
`test/vectors/`, labelled vector-only, with its provenance (source, version and
path) and a SHA-256 manifest that the tests verify. Never add private keys
anywhere else: tests that need keys or malformed key files generate them at
runtime in a temporary directory.

## Security issues

Never report a vulnerability in a public issue; follow [SECURITY.md](SECURITY.md).
