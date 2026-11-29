# n8n-nodes-konsulin

n8n community nodes that connect a self-hosted n8n to the Konsulin federation
as a provider: verified gateway deliveries in, sealed results and signed
gateway requests out.

> **Status: pre-release.** Under active development and not released yet.
> Nodes, parameters and behaviour may change before 1.0.

## What it contains

- **Konsulin Trigger**: accepts async and sync service invocations and gateway
  events, verifies, authorizes, deduplicates and decrypts them, and emits one
  item with the payload, gateway-asserted metadata and an opaque reply handle.
- **Konsulin Gateway**: signed requests to the gateway API, sealing and sending
  results, and status-only replies.
- **Konsulin Gateway API** credential: gateway origin, party id, signing key and
  encryption key.

## Security model

The nodes fail closed: a delivery reaches a workflow only after its signature,
claims, body hash, encrypted envelope and replay checks all pass, with gateway
keys selected by `kid` from the gateway JWKS. Keys, tokens and payloads never
reach logs, and the package has zero runtime dependencies. See
[SECURITY.md](SECURITY.md).

## Requirements

Self-hosted n8n 2.21 or later on Node.js 22.16 or later, running as a single
process (replay protection is held in memory). Developed and tested on n8n 2.49
and Node.js 24.

## Documentation

- [Decision record](docs/decision-record.md): the binding v1 design rulings.
- [Security policy](SECURITY.md): reporting vulnerabilities, scope and
  invariants.
- [Contributing](CONTRIBUTING.md): contract-only rule, TDD and the quality
  gate.
- [Branch protection](docs/branch-protection.md): repository settings for
  maintainers.

Installation, configuration and the operations runbook arrive with the first
release.

## License

[MIT](LICENSE)
