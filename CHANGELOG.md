# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - Unreleased

Breaking release for the gateway v0.2.0 listing-mode and listing-update
contract. Bump the package version with `npm version minor` at release time.

### Breaking

- Konsulin Trigger: the `Accept` parameter is replaced by `Kind`
  (`invocation` or `event`, default `invocation`). Async vs sync is no longer
  chosen on the trigger.
- Konsulin Trigger: the invocation mode now comes from the signed mode claim
  in the delivery token, and the body must match it (`400 body.shape`
  otherwise). A missing or invalid claim is refused with `401 token.mode`.
  `Respond` applies to async deliveries only (sync deliveries are always
  answered by the workflow).
- Konsulin Gateway: Create Listing requires `Mode` (`sync` or `async`) for
  `Invocation` = `webhook` (never sent for `commodity`), and always sends
  `Billing`.

### Added

- Konsulin Gateway: `Update Listing` (`PATCH /v1/listings/{id}`, owner only,
  Idempotency-Key required), `Get Listing` by ID or exact name, and
  `List My Listings` (optional exact Name filter, one n8n item per listing).
- Konsulin Gateway: Create Listing parameters `Billing`, `Period` and `Quota`
  (subscription listings), with local validation before sending.

### Changed

- Listing error mapping keeps the HTTP status and gateway code and uses a
  constant sentence per refusal: 400, 401, 403, 404, 409 and 422 (the gateway
  message is never shown).
- Listing refusals and validators are shared in
  `nodes/KonsulinGateway/operations/listing-fields.ts`.
