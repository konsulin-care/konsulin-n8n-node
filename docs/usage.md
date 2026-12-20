# Usage

Reference for the **Konsulin Gateway API** credential, the **Konsulin Trigger**
and the **Konsulin Gateway** node. The binding design rulings are in the
[decision record](decision-record.md); the operating rules in the
[hardening runbook](hardening.md). Party ids, services and hosts below are
placeholders.

## Credential

| Field                  | Meaning                                                                                                                                                                                    |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Gateway URL            | The gateway's https origin, such as `https://gateway.example.com`: no path, query or user info. There is no insecure option.                                                               |
| Party ID               | Your party id (`pty-test-provider`): the only token audience accepted, and the issuer of your signed requests.                                                                             |
| Signing Algorithm      | `EdDSA` (Ed25519, default) or `ES256` (P-256). The key must be of this type.                                                                                                               |
| Signing Private Key    | Unencrypted PKCS#8 PEM, a private JWK, or the SDK's raw base64 form.                                                                                                                       |
| Key ID                 | The `kid` registered for the signing key. Empty means its RFC 7638 thumbprint. Set it when the registered kid differs (an ES256 key registered through the SDK, see C11 in the proposals). |
| Encryption Private Key | Your single X25519 key, in the same formats. Invocations are sealed to it and reply handles are bound to it.                                                                               |
| TLS SPKI Pins          | Optional `sha256/<base64>` pins of the gateway's TLS key, separated by commas or line breaks (at most 16). They add to certificate validation; a request whose key matches none fails.     |

The connection test fetches the gateway JWKS and your party JWKS (both public)
and checks that they publish your signing kid and your encryption key.

## Konsulin Trigger

Production webhook URL: `https://n8n.example.com/webhook/<webhook id>/konsulin`
(POST). Register exactly this URL with the gateway.

| Parameter                          | Meaning                                                                                                                                                           |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Kind                               | Invocation (default) or Gateway Event. Invocations are async or sync by the signed `mode` claim, never by body shape.                                             |
| Service                            | The only service this trigger accepts (`svc-test`); a delivery for any other gets 403.                                                                            |
| Sender Policy                      | Allowlist (default) or Any Sender. Prefer the allowlist.                                                                                                          |
| Allowed Senders                    | Party ids allowed to invoke, separated by commas or line breaks.                                                                                                  |
| Max Requests per Sender per Minute | Fixed one-minute window per service and sender; over it a sender gets 429 and the gateway retries. Default 60; 0 disables it.                                     |
| Respond                            | Async deliveries only: Immediately (200 once verified) or From the Node (the workflow answers with Respond). Sync deliveries are always answered by the workflow. |
| Max Envelope Age (Seconds)         | How old a sealed envelope may be on arrival: 1 to 900, default 300.                                                                                               |
| Data Format                        | How the decrypted `data` is emitted: JSON (parsed), Text (UTF-8) or Binary (binary property `data`).                                                              |
| Event Purposes                     | Gateway Event only: the purposes accepted; any other gets 403.                                                                                                    |

The trigger refuses every request (500) unless the workflow's own settings save
no successful, failed or manual execution, so decrypted data is never stored.

### What the workflow receives

An invocation emits one item: `data` (absent for Binary) and `konsulin` with
`kind: "invocation"`, `mode` (`async` or `sync`), `webhookId`, `from` (the
gateway-asserted sender), `service`, the optional gateway-asserted `listingId`,
`userRef` and `paymentId`, `receivedAt` and `reply`, an opaque handle that only
your credential can open. An event emits `event` (the verified JSON body) and
`konsulin` with `kind: "event"`, `purpose` and `eventId`. The trigger never
emits the token, the envelope, the wrapper or the result ticket.

### Status map

| Status                       | When                                                                                                                                                                                                                                                                                   |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 200 `{"status":"accepted"}`  | Async invocation accepted, Respond: Immediately.                                                                                                                                                                                                                                       |
| 200 `{"status":"duplicate"}` | Async delivery already completed: not run again.                                                                                                                                                                                                                                       |
| 202                          | Gateway event received (`{"status":"received"}`), or already received (`{"status":"duplicate"}`).                                                                                                                                                                                      |
| 400                          | Not a POST, not `application/json`, any Content-Encoding, wrong body shape (`body.shape`, including a body that does not match the claimed mode), malformed or undecryptable envelope, wrapper binding or freshness failure, replayed envelope nonce, `data` not in the format.        |
| 401                          | Missing or invalid token: signature, `kid` absent after a fresh JWKS fetch, `typ`, `alg`, issuer, audience, expiry, body hash, Webhook-Id mismatch, result ticket, and `token.mode` (the signed `mode` claim is missing, not a string, or not `async`/`sync`; event tokens ignore it). |
| 403                          | Wrong service, sender not allowed, event purpose not accepted.                                                                                                                                                                                                                         |
| 409                          | Envelope sealed before the trigger's replay store started (restart rule), or a completed sync call delivered again.                                                                                                                                                                    |
| 413                          | Body over 1 MiB, or `data` over 524 288 characters or 393 216 bytes.                                                                                                                                                                                                                   |
| 429                          | Sender over its rate limit.                                                                                                                                                                                                                                                            |
| 503                          | Gateway JWKS unreachable or its refetch throttled, the same delivery still in flight, or a replay store is full.                                                                                                                                                                       |
| 500                          | Execution saving enabled, invalid trigger configuration or credential, an unexpected error, or a workflow that never answered.                                                                                                                                                         |

The node is stricter than SDK v0.2.0: a delivery token without a `mode` claim
is refused with 401 `token.mode`; there is no fallback for older gateways.
Sync invocations always use n8n's `responseNode` mode. Refusal bodies are
constant (`{"status":"rejected"}`, `{"status":"unavailable"}` or
`{"status":"error"}`). Logs carry a reason code (such as `token.body_hash`,
`authz.sender`, `replay.in_flight`) and, once the token verified, the webhook id.

### Replay, retries and restarts

- Each `webhook_id` is in flight or done. A delivery answered 2xx or 4xx (but 429) is done; one answered 429 or 5xx, or whose connection dropped, is
  released, and the gateway's retry runs again. A delivery still in flight gets 503. Envelope nonces are deduplicated per sender alongside.
- The stores hold up to 100 000 entries each and are never evicted: when the
  store is full, new deliveries get 503 until entries expire (24 hours or more
  for delivery ids, 10 minutes or more for nonces).
- Replay state lives in the n8n process. After a restart, envelopes sealed
  before the restart (60 seconds of skew) are refused with 409 and the caller
  invokes again. Treat `konsulin.webhookId` as an idempotency key in side
  effects.
- **Respond: Immediately is at most once**: the 200 is sent before the workflow
  runs, so a workflow that then fails is not retried by the gateway. Use node
  mode when a failure must lead to a retry.

## Konsulin Gateway

Every operation but Signed Request, Create Listing, Update Listing, Get Listing
and List My Listings takes the item's **Reply Handle** (default
`{{ $json.konsulin.reply }}`; after nodes that replace the item, use
`{{ $('Konsulin Trigger').item.json.konsulin.reply }}`). A handle another
credential sealed, or one that was altered, is refused (`reply.invalid`).

### Respond

Answers an async invocation in node mode with 200 (acknowledge), 402 (payment
required), 429 or 503 (busy): that status, an empty body and no Content-Type.
It refuses sync invocations (`reply.respond_sync`) and invocations the trigger
already answered with Respond: Immediately (`reply.already_answered`), since n8n
would drop that answer silently.

**Respond 200 before Send Result** in node mode: otherwise n8n answers 500 when
the workflow ends, the gateway retries and the result ticket is already spent.

### Seal Result

Seals the result for the caller and outputs `{ jwe, contentType }` without
sending it: a bound envelope from your party to the caller for the invoked
service, with a fresh nonce, encrypted to the caller's single X25519 key from
the gateway (`GET /v1/parties/{id}/jwks`, cached 60 seconds).

### Send Result

- **Result Source**: an item field as JSON (default field `result`, dots for
  nested fields), Text, or a binary property. At most 393 216 bytes.
- **Sync**: answers the HTTP request with 200, the compact JWE as the body and
  Content-Type exactly `application/jose`, plus `X-Quota-Remaining` when Quota
  Remaining is set (1 to 18 digits). The deadline is **13 seconds** after
  arrival, checked before and after sealing; a late result is never sent, n8n
  answers 500 and the gateway's retry runs the workflow again
  (`reply.deadline`).
- **Async**: posts the result with the invocation's result ticket. The result is
  sealed once and sent with one Idempotency-Key and identical bytes on up to
  three attempts. Outputs `accepted`, or `already_reported` when the gateway
  answers that the ticket was used on attempt 2 or 3 after our own earlier
  attempt failed in transit (network error, timeout or 5xx). The same answer on
  the first attempt is an error, and when no attempt got a final answer the
  outcome is reported as unknown. A ticket with less than 60 seconds left is
  refused locally (`reply.ticket_expiring`); an invocation without a ticket
  cannot get a result (`reply.no_ticket`).
- One HTTP answer per invocation per run: a second Respond or sync Send Result
  for the same invocation is refused (`reply.answered`).

### Signed Request

Calls a plain `/v1/` path on the credential's gateway (`..`, encoded dots,
backslashes, `//`, `?` and `#` in the path are refused; query parameters go in
their own field) with GET, POST, PUT, PATCH or DELETE and an optional JSON body.
Each attempt carries a fresh 60-second `ks-party+jwt`; 429, 5xx and network
failures are retried up to three attempts (waits of 0.5 and 1.5 seconds), 402
and other 4xx are final. Redirects are never followed, responses are capped at
1 MiB and the pins apply. Writes send an **Idempotency Key** (8 to 128 of
`A-Z a-z 0-9 . _ : -`), the same on every retry; empty means a fresh key per
request. Make a fixed key a per-item expression (for example
`{{ 'order-' + $json.orderId }}`): one key reused for different bodies is
refused by the gateway. Outputs `{ status, body, idempotencyKey }`.

### Create Listing

Creates a listing for your party (`POST /v1/listings`) through the same path
as Signed Request: a fresh `ks-party+jwt` per attempt, the same retries, pins
and limits. **A listing cannot be deleted**, so every value is checked before
anything is sent.

| Parameter       | Meaning                                                                                                                                                                                                                                                                      |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Name            | Required, not empty. Names are unique only among non-retired listings.                                                                                                                                                                                                       |
| Description     | Optional; empty sends none.                                                                                                                                                                                                                                                  |
| Endpoint URL    | Required: where buyers communicate with you after authorization. An absolute `https` URL (path and query allowed), no user info, no fragment, at most 2048 characters.                                                                                                       |
| Price           | Required: a whole number of at least 0 in minor units of the currency. `0` is a free listing: purchases complete without a payment provider. From an expression, digits only (no decimals, signs, exponents or currency symbols).                                            |
| Invocation      | `commodity` (default): direct channel only. `webhook`: invoked through the gateway's webhooks.                                                                                                                                                                               |
| Mode            | Required for `webhook` and shown only then: `sync` or `async`; never sent for `commodity`. Missing or invalid is refused locally (`listing.mode`).                                                                                                                           |
| Billing         | `one_time` (default), `per_use` or `subscription`; always sent.                                                                                                                                                                                                              |
| Period          | Required for `subscription`, and shown only then: `month`, `quarter` or `year`; not sent otherwise.                                                                                                                                                                          |
| Quota           | Optional positive whole number for `subscription` only; 0 or empty leaves it unset; refused locally with Metering `provider`.                                                                                                                                                |
| Price Scope     | `party` (default), or `user`: priced per user, so each payment must name a customer reference.                                                                                                                                                                               |
| Metering        | `gateway` (default): the gateway keeps entitlement, and a paid purchase grants lifetime access. `provider`: quota and expiry are left to your endpoint.                                                                                                                      |
| Idempotency Key | 8 to 128 of `A-Z a-z 0-9 . _ : -`, the same on every retry; empty means a fresh key per item. A fixed per-item key (for example `{{ 'listing-' + $json.sku }}`) is sent again when the workflow reruns; the published contract does not say how long the gateway keeps keys. |

Invocation, Billing, Price Scope and Metering are always sent, with the
gateway's defaults unless changed. Outputs `{ listing_id, state }` (`state` is
`active`).

### Update Listing

`PATCH /v1/listings/{id}` for a listing your party owns, through the Signed
Request path; an Idempotency Key is required. **Update Fields** holds only the
mutable fields set in the item: `description`, `endpoint_url`, `price`, `mode`
(webhook listings only, while paused), `quota` (subscription listings) and
`state` (`active` to `paused` or back; `active`/`paused` to `retired`, which is
final). The patch must be non-empty; immutable or unknown fields and an empty
patch are refused (`400 GW-PAY-006`). The same key with a different body is
refused (`422`), an in-flight duplicate with `409 GW-API-002`. Outputs the full
updated owner row. By Name resolves the single non-retired match; a
retired-only match is refused locally (`listing.retired`).

### Get Listing

Outputs the owner row selected **By ID** (`GET /v1/listings/{id}`) or **By
Name** (`GET /v1/listings/mine?name=...`). The owner row carries `listing_id`,
`provider_party_id`, `name`, `description`, `endpoint_url`, `price`,
`currency`, `state`, `invocation`, `price_scope`, `metering`, `mode`, `billing`,
`period`, `quota` and `pending_deliveries`. By Name takes the single
non-retired match; when only retired matches exist it returns the newest
(largest `listing_id`); no match is refused locally with the same sentence as
a 404.

### List My Listings

`GET /v1/listings/mine`, optionally filtered by an exact **Name Filter**
(`?name=`), outputs the owner rows in every state. Each listing becomes one
n8n item; an empty list outputs no items. Names are unique only among
non-retired listings.

### Listing refusals

Listing operations keep the HTTP status and gateway code; the gateway's own
message is never shown. Each status with its own sentence:

| Answer           | Error                                                                                                                                     |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| 400              | The gateway refused the listing as invalid (`GW-PAY-006` for immutable/unknown fields or an empty patch); mode changes only while paused. |
| 401              | The gateway refused the party token: check the credential's signing key and Key ID.                                                       |
| 403              | The gateway refused the listing request: this party is not active.                                                                        |
| 404 `GW-PAY-005` | Unknown listing, or it is not owned by this party.                                                                                        |
| 409 `GW-PAY-008` | A listing with this name already exists among your party's active listings.                                                               |
| 409 `GW-API-002` | The same request with this Idempotency Key is still in progress.                                                                          |
| 422              | This Idempotency Key was already used with a different request.                                                                           |
| other 409        | The gateway refused the listing with a conflict.                                                                                          |

Other answers are reported as for Signed Request.

### Errors

Failures are neutral n8n errors: the gateway's answers carry the HTTP status and
the gateway error code, everything else a reason code (`Reason: <code>`). With
Continue On Fail the node outputs `{ error, reason, status?, gatewayCode? }`
for the failed item and goes on. Nothing in an error holds a token, key, handle,
envelope or data.

## Limits

| Limit                              | Value                                              |
| ---------------------------------- | -------------------------------------------------- |
| Request body (trigger)             | 1 MiB, no Content-Encoding                         |
| `data`                             | 524 288 chars, 393 216 bytes                       |
| Clock skew on tokens and envelopes | 60 seconds                                         |
| Gateway JWKS cache                 | 5 minutes; unknown kid: one refetch per 30 seconds |
| Replay stores                      | 100 000 entries each                               |
| Sync reply deadline                | 13 seconds after arrival                           |
| Gateway request timeout            | 10 seconds per attempt                             |
