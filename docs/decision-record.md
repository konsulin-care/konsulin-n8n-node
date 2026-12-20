# Decision record — n8n-nodes-konsulin v1

Finalized 2026-11-29. This page is the record v1 is built against. Any change
needs explicit maintainer approval.

## Scope

Public, MIT, party-side connectivity for a self-hosted n8n acting as a
provider in the Konsulin federation. It implements only the published wire
contract (gateway API docs, `gateway-sdk-go` v0.2.0). Zero runtime
dependencies: `node:crypto` only. Supported: n8n >= 2.21 (Node >= 22.16);
developed and tested on n8n 2.49.x / Node 24. Out of v1: release workflow,
listing management beyond the listing operations, discovery, shared replay store,
pinned peer keys, in-wrapper sender attestation, `use:enc` key rotation.

## Artifacts

- **Credential `Konsulin Gateway API`**: `gatewayUrl` (https origin only),
  `partyId`, `signingAlgorithm` (EdDSA default, ES256 opt-in),
  `signingPrivateKey`, optional `kid` (default RFC 7638 thumbprint),
  `encryptionPrivateKey` (X25519), optional `tlsSpkiPins`. No `authenticate`
  block, so generic HTTP nodes cannot use it.
- **Trigger `Konsulin Trigger`**: accepts async invocations, sync invocations
  or gateway events (`ks-event+jwt`, verified pass-through); verifies,
  authorizes locally (service, sender allowlist, rate limit), dedupes,
  decrypts, emits one item. Emits `data`, gateway-asserted metadata, and one
  opaque authenticated `reply` handle. It never emits the wrapper, the JWE or
  the delivery JWT.
- **Action `Konsulin Gateway`**: `Signed Request` (fresh `ks-party+jwt` per
  attempt, stable Idempotency-Key, `/v1/` paths on the credential origin only,
  redirects off, pin enforced), `Seal Result`, `Send Result` (sync: raw JWE,
  `application/jose`, deadline received + 13 s; async: seal once, one
  Idempotency-Key, identical bytes, up to 3 attempts), `Respond` (status-only
  reply), `Create Listing` (`POST /v1/listings` through the Signed Request
  path; every value validated before sending, since listings cannot be
  deleted; 400, 401 and 409 reported with constant sentences and the gateway
  code). Added 2026-12 with maintainer approval.

## Rulings

| # | Ruling |
|---|---|
| Respond | Sync replies are sent by `Send Result` via `sendResponse`; "Respond to Webhook" is not used. `responseNode` mode uses static response code 500, so silence or an error is retryable, never a hidden 2xx. |
| Raw body | Any `Content-Encoding` is refused; `body_sha256` covers the exact request bytes; JSON is parsed from those bytes. |
| Dedupe | In-process, bounded (100 000 entries per store); a full store answers 503 and never evicts. A `webhook_id` is `in-flight` or `done(status)`; a 429/5xx or dropped response releases the id and its nonce. |
| Restart | Wrappers whose `iat` predates replay-store creation (minus 60 s) are refused with 409. |
| Executions | The trigger refuses (500) unless workflow settings explicitly disable saving successful, failed and manual executions. There is no override. |
| JWKS | Gateway keys are selected by header `kid` only. An unknown kid triggers one refetch, at most one per 30 s. A throttled or failed fetch answers 503; 401 only after a fresh fetch lacks the kid. |
| C1 `data` | Seal standard padded base64; open accepts standard or base64url. |
| C2 cap | `data` <= 524 288 encoded chars and <= 393 216 decoded bytes. |
| C3 claims | Invocations require the `service` claim; `listing_id` is optional. |
| C4 ticket | `401 GW-HOOK-007` is `already_reported` only on attempt 2+ after our own earlier attempt failed in transit (network, timeout, 5xx); otherwise it is an error. |
| C5 mode | Sync vs async comes from the signed `mode` claim in the delivery token; the body must match the claimed mode. A missing, non-string or other claim is refused 401 `token.mode`. Stricter than SDK v0.2.0: a missing claim is refused, with no fallback for older gateways. |
| C6 | One seal per result send; the same Idempotency-Key and bytes on every retry. |
| C7 kid | Party `kid` override allowed, default thumbprint. Inbound JWE needs a non-empty kid. |
| C8 | Exactly one X25519 key per credential. |
| C10 | Reply Content-Type is exactly `application/jose`. |
| R6 | No pinned peer encryption keys in v1; documented as an upstream proposal. |

## Inbound status map

401 token/signature/claims/body hash, including `token.mode` (missing or invalid signed mode claim; event tokens ignore mode) · 403 wrong service or sender · 413 too
large · 400 body shape, JWE or wrapper failure (incl. nonce replay) · 409
pre-restart wrapper or duplicate completed sync call · 200 `duplicate` for a
completed async delivery · 429 rate limit · 503 JWKS unavailable, store full,
same id in flight · 500 execution-saving enabled or unexpected error. Bodies
are constant strings; logs carry a reason code and, once verified, the
webhook id only.

## Engineering

Strict TDD per behaviour (red, green, refactor, commit). TypeScript strict;
files <= 300 lines; JSDoc on every export; no `any`. Tests alongside source;
vectors under `test/vectors/` with provenance and a SHA-256 manifest. Single
entry point `mise run qc --<check>`, used by lefthook and CI alike. CI runs on
`pull_request` only with read-only permissions and SHA-pinned actions.
