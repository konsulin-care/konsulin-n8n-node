# Upstream proposals

Points where the published gateway contract (API documentation and
`gateway-sdk-go` v0.1.1) contradicts itself or leaves a gap, written as neutral
issue drafts for the gateway and SDK maintainers. Each states what was
observed, the strict reading `n8n-nodes-konsulin` v1 implements (binding in the
[decision record](decision-record.md)), and a proposal. None of them is worked
around silently.

## C1 Encoding of the wrapper's `data`

- **Observed:** the documentation describes `data` as base64url; the SDK and its
  test vector produce standard padded base64, and SDK receivers accept nothing
  else.
- **v1:** seals standard padded base64, so SDK receivers can open it; opens
  either alphabet.
- **Proposal:** specify standard padded base64 (what deployed SDKs send), or
  require receivers to accept both alphabets.

## C2 Size limit of `data`

- **Observed:** the documentation caps the decoded data at 384 KiB; the SDK
  allows up to 524 288 decoded bytes.
- **v1:** at most 524 288 encoded characters before decoding and at most
  393 216 decoded bytes.
- **Proposal:** state one limit, in both encoded characters and decoded bytes,
  in the documentation and the SDK.

## C3 `service` and `listing_id` in delivery tokens

- **Observed:** both claims appear in the contract text and the golden vector,
  but not in the token-kinds table; the SDK treats them as conditional.
- **v1:** an invocation without `service` is refused (403); `listing_id` is an
  optional pass-through.
- **Proposal:** list both claims in the token-kinds table with their presence
  rules (`service` required for invocations).

## C4 Meaning of `401 GW-HOOK-007` on a result post

- **Observed:** one part of the contract reads this answer as "already
  reported", to be treated as success; the error catalog and the SDK read it as
  "ticket invalid or already used".
- **v1:** the answer counts as `already_reported` only on attempt 2 or 3 of one
  send, after our own earlier attempt failed in transit (network error,
  timeout or 5xx); on the first attempt it is an error.
- **Residual:** a ticket that expires between our attempts would answer the
  same, and would read as already reported. v1 refuses to start a send with
  less than 60 seconds left on the ticket (the retry budget is about 32
  seconds), so this cannot happen in v1, at the cost of results that are not
  sent close to expiry.
- **Proposal:** distinct answers for "this ticket was already used for an
  accepted result" and "ticket invalid or expired", ideally echoing the
  Idempotency-Key of the accepted result, so a sender can confirm its own
  delivery instead of inferring it.

## C5 No claim distinguishes sync from async invocations

- **Observed:** nothing signed tells the receiver whether an invocation is sync
  or async; only the body shape differs (a bare compact JWE or an object).
- **v1:** the mode is fixed by the trigger's configuration and the body shape
  must match it (400 otherwise).
- **Proposal:** a `mode` claim (`sync` or `async`) in `ks-delivery+jwt`, covered
  by the signature, so the body shape is bound to what the gateway routed.

## C6 Result idempotency versus fresh sealing

- **Observed:** the result endpoint answers 422 to the same Idempotency-Key with
  a different body, and every seal produces different bytes (fresh ephemeral
  key, IV and nonce).
- **v1:** seals once per send and reuses the same key and identical bytes on
  every retry.
- **Proposal:** say so in the result endpoint's documentation, and offer an SDK
  helper that seals once and retries with the stored bytes.

## C7 Party key ids

- **Observed:** the gateway accepts any registered string as a party's signing
  `kid`, while the SDK derives the RFC 7638 thumbprint. For the encryption key,
  one source says its `kid` equals the signing `kid`, the SDK uses the
  encryption key's own thumbprint.
- **v1:** the credential's Key ID overrides the signing `kid` (default: the
  thumbprint). An inbound JWE must carry a non-empty `kid`, which is not
  matched against a guess.
- **Proposal:** specify how both kids are derived, or that both are free
  strings that receivers must not interpret.

## C8 No rotation for the encryption key

- **Observed:** the key rotation operation takes no encryption public key, so a
  party's `use:enc` key cannot be rotated.
- **v1:** exactly one X25519 key per credential, and a party JWKS with zero or
  several `use:enc` keys is refused.
- **Proposal:** an encryption key rotation with an overlap window, with the rule
  senders follow to pick the key (by `kid`) while two are published.

## C9 Grace window of the gateway JWKS

- **Observed:** the JWKS documentation says only the current signing key is
  published; the operations documentation serves the current and the previous
  key.
- **v1:** no impact: keys are selected by `kid`, and an unknown `kid` causes one
  rate-limited refetch.
- **Proposal:** align the two documents.

## C10 Content-Type of a sync reply

- **Observed:** the SDK README shows `application/jose+jwt`; the contract says
  `application/jose`.
- **v1:** answers exactly `application/jose`, written as raw bytes so no charset
  is added.
- **Proposal:** correct the SDK README.

## C11 EC thumbprints in the SDK

- **Observed:** SDK v0.1.1 computes the JWK thumbprint of a P-256 key over
  `crv`, `kty` and `x` only; RFC 7638 requires `crv`, `kty`, `x` and `y`.
- **v1:** thumbprints follow RFC 7638, so an ES256 party's default kid can
  differ from an SDK-derived one; the credential's Key ID absorbs the
  difference.
- **Proposal:** include `y` in the SDK's EC thumbprint, with a migration note
  for parties registered with the old value.

## Pinned peer keys and sender attestation

- **Observed:** senders take a party's encryption key from the gateway's party
  JWKS, and the sender of an invocation is known only from the gateway's
  signature. A breached gateway can serve a forged encryption key (and read
  what is sealed to it) and can assert any sender.
- **v1:** out of scope; documented in the README's security model.
- **Proposal:** optional pinned peer keys (encryption key thumbprints exchanged
  out of band and checked before sealing), and sender attestation inside the
  encrypted wrapper (the sender signs the wrapper with its party key), so a
  receiver can verify the sender without trusting the gateway.

## `use:enc` key rotation

See C8: a rotation path for the encryption key, with an overlap window and a
`kid` rule for senders, is the prerequisite for any receiver to support more
than one encryption key.

## n8n guidance on workflow static data

- **Observed:** the gateway's n8n integration guidance suggests workflow static
  data for deduplication. n8n saves static data after an execution ends, and
  the last writer wins, so two concurrent executions both see a delivery as new.
- **v1:** deduplicates in process memory, atomically per delivery, and requires
  a single webhook-receiving process ([hardening](hardening.md)).
- **Proposal:** replace the advice: static data is not suitable for replay
  protection; use an atomic store, or this package's trigger.
