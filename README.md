# @konsulin/n8n-nodes-konsulin

n8n community nodes that connect a self-hosted n8n to the Konsulin federation
as a provider: verified gateway deliveries in, sealed results and signed
gateway requests out.

> **Status: pre-release.** Under active development and not released yet.
> Nodes, parameters and behaviour may change before 1.0.

## What it contains

- **Konsulin Trigger**: choose Kind Invocation (async or sync by the signed
  `mode` claim) or Gateway Event, then verifies, authorizes, deduplicates and
  decrypts deliveries and emits one item with the payload, gateway-asserted
  metadata and an opaque reply handle.
- **Konsulin Gateway**: answers an invocation with a status (Respond), seals a
  result for the caller (Seal Result), sends it in the HTTP response or through
  the gateway (Send Result), sends party-signed gateway requests (Signed
  Request), and creates, updates, gets and lists listings (Create Listing,
  Update Listing, Get Listing, List My Listings).
- **Konsulin Gateway API** credential: gateway origin, party id, signing key,
  encryption key and optional TLS pins. Generic HTTP nodes cannot use it.

The package implements only the published wire contract of the gateway and has
zero runtime dependencies (`node:crypto` and the `n8n-workflow` that n8n
provides).

## Requirements

- Self-hosted n8n 2.21 or later on Node.js 22.16 or later. Developed and tested
  on n8n 2.49 and Node.js 24; the real-n8n smoke test runs the n8n 2.49 image.
- One n8n process receives the webhooks: replay protection is held in memory
  ([hardening](docs/hardening.md)).
- A public https URL for n8n (for example `https://n8n.example.com`), which the
  gateway delivers to.

## Install (pinned and checksummed)

Let the environment manage community packages, pinned to an exact version and
its npm integrity checksum, so n8n installs exactly what you reviewed and the UI
cannot install anything else:

```sh
N8N_COMMUNITY_PACKAGES_MANAGED_BY_ENV=true
N8N_COMMUNITY_PACKAGES='[{"name":"@konsulin/n8n-nodes-konsulin","version":"<exact version>","checksum":"<sha512 integrity>"}]'
N8N_UNVERIFIED_PACKAGES_ENABLED=true
```

- Take the checksum from the registry for that exact version:
  `npm view @konsulin/n8n-nodes-konsulin@<exact version> dist.integrity` prints the
  `sha512-...` value to paste as `"checksum"`.
- `N8N_UNVERIFIED_PACKAGES_ENABLED=true` is set explicitly because this package
  is not an n8n-verified node and newer n8n versions disable unverified
  packages by default.
- To upgrade, change the version and the checksum together, after reviewing the
  release, and restart n8n.

Apply the rest of the [hardening runbook](docs/hardening.md) before the first
production delivery.

## Quick start

1. Register your party with the gateway (signing key, X25519 encryption key,
   endpoint `https://n8n.example.com/webhook/<webhook id>/konsulin`).
2. In n8n, create a **Konsulin Gateway API** credential with the gateway URL,
   your party id and both private keys ([usage](docs/usage.md#credential)), and
   run its connection test: it checks that the gateway publishes your keys.
3. Import one of the [example workflows](examples/), choose your credential in
   its Konsulin nodes, set the **Kind** (Invocation or Gateway Event), the
   service and the allowed senders, and for webhook listings set the **Mode**
   (Sync or Async); replace the **Build Result** step with your service:
   - `async-ack-immediately.json`: answer 200 at once, then post the result;
   - `async-with-result.json`: answer 200 from the workflow, then post the
     result;
   - `sync-reply.json`: answer with the sealed result within 13 seconds;
   - `gateway-events.json`: receive verified gateway events.
4. Keep the workflow settings that save no execution (the examples have them;
   the trigger refuses every request otherwise), then publish the workflow and
   give the gateway its production webhook URL.

## Security model

The nodes fail closed: a delivery reaches a workflow only after its signature,
claims, body hash, encrypted envelope and replay checks all pass, with gateway
keys selected by `kid` from the gateway JWKS. There is no option to skip a
check, ignore expiry or TLS errors, or log plaintext. Keys, tokens, tickets and
payloads never reach logs or error messages, which carry reason codes only.

**Gateway-asserted identity is not an authorization.** The sender
(`konsulin.from`), user and payment references and every event are asserted by
the gateway's signature. The trigger authorizes locally: one service per
trigger, a sender allowlist (the default) and a per-sender rate limit. Keep the
allowlist to the parties you serve, and decide in the workflow what each sender
may do (quotas, payment, per-user rules).

**What a breached gateway can do:** sign deliveries and events that pass
verification, so it can invoke your service as any party on your allowlist
(within the rate limit), send gateway events, withhold or delay deliveries,
and answer a result retry as already reported. It also serves the party keys:
it can hand you a forged encryption key for a caller and read the results you
seal to it (pinned peer keys are a [proposal](docs/upstream-proposals.md), not
in v1).

**What it cannot do:** read invocations sealed to your encryption key, act with
your keys, run a workflow for another service or a sender outside your
allowlist, replay a completed delivery or an envelope nonce, make your nodes
call another host than the credential's gateway origin, or make the trigger
store decrypted data in executions.

**AI agents.** n8n's strict lint for community nodes requires the Konsulin
Gateway node to be marked usable as a tool, but n8n only offers community nodes
to AI agents when `N8N_COMMUNITY_PACKAGES_ALLOW_TOOL_USAGE` is enabled. Leave it
off for this package and never connect the node to an AI agent: Signed Request
would then send requests signed as your party on the agent's choice, and Create
Listing would create listings that cannot be deleted.

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Documentation

- [Usage](docs/usage.md): credential fields, trigger parameters and the status
  map, the operations, deadlines, result semantics and limits.
- [Hardening runbook](docs/hardening.md): the n8n environment and operating
  rules the nodes are built for.
- [Upstream proposals](docs/upstream-proposals.md): contract contradictions and
  proposals for the gateway and SDK maintainers.
- [Example workflows](examples/): importable, sanitized starting points.
- [Decision record](docs/decision-record.md): the binding v1 design rulings.
- [Security policy](SECURITY.md): reporting vulnerabilities, scope and
  invariants.
- [Contributing](CONTRIBUTING.md): contract-only rule, TDD and the quality
  gate.
- [Branch protection](docs/branch-protection.md): repository settings for
  maintainers.

## Development

`mise run deps`, `mise run hooks`, then `mise run qc` runs the nine default
checks. `mise run qc -- --e2e` runs the real-n8n smoke test in Docker against
the n8n image pinned by digest in `e2e/n8n-image.txt`, with keys generated for
the run. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
