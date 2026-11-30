# Branch protection and repository settings

Settings a maintainer applies by hand in the GitHub repository settings;
nothing here is automated. Apply them before the first pull request is merged,
and check them again after every change to `.github/workflows/`.

## Default branch

Settings, Branches: add a protection rule (or an equivalent ruleset) for the
default branch with:

- Require a pull request before merging
  - Required approvals: 1
  - Dismiss stale pull request approvals when new commits are pushed
  - Require review from Code Owners (`.github/CODEOWNERS`)
  - Require approval of the most recent reviewable push
- Require status checks to pass before merging, with the checks below, and
  require branches to be up to date before merging
- Require conversation resolution before merging
- Require signed commits
- Require linear history
- Do not allow bypassing the above settings, so the rules apply to
  administrators too
- Allow force pushes: off
- Allow deletions: off

### Required status checks

The job names of `.github/workflows/pr-check.yml`; `test/policy/repo-docs.test.ts`
fails when this list and the workflow drift apart.

- `quality`
- `node-compat (floor)`
- `node-compat (lts)`
- `e2e-n8n`
- `actionlint`
- `dependency-review`

The compatibility legs are named by role (`floor` is the `engines.node` floor,
`lts` the current Node.js LTS), not by version, so a Renovate bump of the Node.js
version never renames a required check.

## Actions

Settings, Actions, General:

- Actions permissions: allow only actions created by GitHub plus
  `jdx/mise-action`, and require actions to be pinned to a full-length commit
  SHA.
- Approval for running fork pull request workflows from contributors: require
  approval for all outside collaborators.
- Workflow permissions: read repository contents and packages permissions (a
  read-only `GITHUB_TOKEN` by default).
- Leave "Allow GitHub Actions to create and approve pull requests" off.

The workflows run on `pull_request` into `master` only, declare `contents: read` and use no
repository secrets, so a fork pull request never gets write access or
credentials.

## Security features

Settings, Advanced Security:

- Private vulnerability reporting: on ([SECURITY.md](../SECURITY.md) routes
  reports there).
- Dependency graph: on (the `dependency-review` check needs it).
- Dependabot alerts: on. Dependabot security and version updates stay off:
  Renovate opens the update pull requests.
- Secret scanning: on, with push protection.

## Team

`@konsulin-care/maintainers`, the code owner of every path, must exist as an
organization team with write access, and only maintainers may be members.
