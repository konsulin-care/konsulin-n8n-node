# Security policy

`@konsulin/n8n-nodes-konsulin` verifies, decrypts and signs the traffic between a
self-hosted n8n and a Konsulin gateway. A flaw here can let a forged delivery
start a workflow or expose a sealed payload, so reports are handled as urgent.

## Reporting a vulnerability

Report privately through GitHub private vulnerability reporting: open this
repository's **Security tab** and choose **Report a vulnerability**. Do not open
a public issue, pull request or discussion about a suspected vulnerability.

Include the affected version or commit, the n8n and Node.js versions, the steps
to reproduce and the impact you expect. Do not attach private keys, tickets,
payloads, tokens, JWEs, credential exports or logs that may contain any of
them: describe them instead, or reproduce with keys generated only for the
report. If such material was shared by mistake, say so in the advisory so it can
be rotated.

Reports are acknowledged in the advisory thread. Confirmed issues are fixed
privately where needed and the advisory is published with the fixed release.

## Scope

In scope: everything in this repository, namely the `Konsulin Trigger` and
`Konsulin Gateway` nodes, the `Konsulin Gateway API` credential, the code under
`lib/`, the build tooling and the CI workflows.

Out of scope: the Konsulin gateway itself and other federation parties (use the
gateway's own disclosure channel), n8n core, and the security of the host that
runs n8n.

## Supported versions

| Version              | Supported                         |
| -------------------- | --------------------------------- |
| latest `0.x` release | yes                               |
| older `0.x` releases | no: upgrade to the latest release |

The package is pre-release; until 1.0 only the latest release receives fixes.

## Security invariants

Every change, security fixes included, keeps these:

- **Fail closed.** A bad signature, `typ`, claim, audience, expiry, body hash,
  JWE or envelope denies the request. There is no option to skip verification,
  ignore expiry, pick a key, ignore TLS errors or accept a partial result.
- **Key selection by `kid` only.** Gateway keys come from the gateway JWKS and
  are chosen by the token header `kid`. An unknown `kid` triggers at most one
  rate-limited refetch, then a denial.
- **No plaintext logging.** Tokens, keys, tickets, wrappers, JWEs and decrypted
  `data` never appear in logs or error messages; errors carry reason codes.
- **Zero runtime dependencies.** The published package uses `node:crypto` and
  the `n8n-workflow` that n8n itself provides, nothing else.
- **Replay protection.** Delivery ids and envelope nonces are deduplicated; a
  full replay store refuses new work instead of forgetting entries.
- **Constant-time comparison** for hashes and identifiers taken from tokens.

## Repository hygiene

- Nothing secret is committed. Tests generate their keys at runtime; the only
  committed private keys are published, vector-only SDK and RFC test vectors
  under `test/vectors/`.
- `mise run qc -- --secrets` (gitleaks plus a forbidden-content check) runs
  before every commit and push, and in CI over the full history.
