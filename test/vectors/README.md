# Test vectors

**vector-only: published test material, never used in any environment.**

Every file in this directory is public conformance material copied from a
published source: the MIT-licensed Konsulin gateway SDK for Go and the IETF
RFCs. Key material in these files exists only to prove interoperability in
tests; it protects nothing, and no gateway, party or deployment uses it.

## Rules

- **never edit by hand.** Files are byte-identical copies (SDK) or
  transcriptions of RFC text whose values the tests recompute.
- Re-mirror only with the procedure below, then update `MANIFEST.json` in the
  same commit. `manifest.test.ts` fails on a missing, extra or changed file.
- Only the files listed here are mirrored. Settlement, access and approval
  vectors from the SDK are deliberately left out.
- This is the only place private keys may be committed. Tests that need any
  other key generate it at runtime.
- Secret scanners skip only this directory: `.gitleaks.toml` allowlists
  `^test/vectors/` and `.gitguardian.yaml` ignores `test/vectors/**`.

## SDK vectors (`sdk-v0.1.1/`)

| Field                            | Value                                                                                       |
| -------------------------------- | ------------------------------------------------------------------------------------------- |
| Source module                    | `github.com/konsulin-care/gateway-sdk-go`                                                   |
| Version                          | `v0.1.1`                                                                                    |
| Origin commit                    | `e6a8e9549b5392831854082ad5d3435c85512efa` (tag `refs/tags/v0.1.1`)                         |
| go.sum hash                      | `h1:aduDWB7aTChFEbNugwhfsBhEK7/yGnyEsjdmnC7dzIM=`                                           |
| Fetched                          | 2026-11-29, verified against sum.golang.org                                                 |
| Generator                        | upstream SDK (golden files mirrored there from the gateway)                                 |
| Upstream golden `gateway_commit` | `1b50ae04594a6f5ab2e897cc1084e621d85e34c3` (from the SDK's `testdata/golden/MANIFEST.json`) |

| File                                      | Upstream path                                  | Contents                                                            |
| ----------------------------------------- | ---------------------------------------------- | ------------------------------------------------------------------- |
| `sdk-v0.1.1/gateway-jwks.json`            | `testdata/golden/gateway-jwks.json`            | gateway public JWKS (one OKP/Ed25519 `use:sig` key)                 |
| `sdk-v0.1.1/ks-delivery.json`             | `testdata/golden/ks-delivery.json`             | `ks-delivery+jwt` with claims and body                              |
| `sdk-v0.1.1/ks-event-service-result.json` | `testdata/golden/ks-event-service-result.json` | `ks-event+jwt` (purpose `service-result`) with claims and body      |
| `sdk-v0.1.1/ks-result.json`               | `testdata/golden/ks-result.json`               | `ks-result+jwt` result ticket with claims                           |
| `sdk-v0.1.1/ks-party.json`                | `testdata/golden/ks-party.json`                | `ks-party+jwt` signed by the test-only party key                    |
| `sdk-v0.1.1/testonly-party-private.key`   | `testdata/golden/testonly-party-private.key`   | test-only Ed25519 party key (std base64, seed then public key)      |
| `sdk-v0.1.1/bound-v1-decrypt.json`        | `envelope/testdata/bound-v1-decrypt.json`      | bound envelope v1 JWE with its recipient key, plaintext and binding |

The SHA-256 of each golden file equals the hash in the SDK's own
`testdata/golden/MANIFEST.json`.

## SDK vectors (`sdk-v0.2.0/`)

| Field                            | Value                                                                                       |
| -------------------------------- | ------------------------------------------------------------------------------------------- |
| Source module                    | `github.com/konsulin-care/gateway-sdk-go`                                                   |
| Version                          | `v0.2.0`                                                                                    |
| Origin commit                    | `4b82c2fa064a01dde163d5c466825cbfecc846db` (tag `refs/tags/v0.2.0`)                         |
| Fetched                          | 2026-11-29, verified against sum.golang.org                                                 |
| Generator                        | upstream SDK (golden files mirrored there from the gateway)                                 |
| Upstream golden `gateway_commit` | `682ae06fef9dc89fc4c882a35bfe767e5ae1346e` (from the SDK's `testdata/golden/MANIFEST.json`) |

Only `ks-delivery.json` is mirrored because it is the only golden file changed
since `v0.1.1`; it now carries `"mode":"async"`.

| File                          | Upstream path                      | Contents                               |
| ----------------------------- | ---------------------------------- | -------------------------------------- |
| `sdk-v0.2.0/ks-delivery.json` | `testdata/golden/ks-delivery.json` | `ks-delivery+jwt` with claims and body |

## RFC vectors (`rfc/`)

Transcribed by hand on 2026-11-29 from the RFC text served at
https://www.rfc-editor.org/rfc/ (generator: RFC transcription). Each file
names its source sections in a `source` member, and `rfc-vectors.test.ts`
recomputes every transcribed value with `node:crypto` alone.

| File                                  | Source                                  | Contents                                                                           |
| ------------------------------------- | --------------------------------------- | ---------------------------------------------------------------------------------- |
| `rfc/rfc8037-ed25519.json`            | RFC 8037 A.1-A.4                        | Ed25519 private and public JWK, RFC 7638 thumbprint, deterministic JWS signature   |
| `rfc/rfc8037-x25519.json`             | RFC 8037 A.6, RFC 7748 6.1              | X25519 recipient and ephemeral keys, example header, shared secret Z               |
| `rfc/rfc7518-ecdh-es.json`            | RFC 7518 Appendix C                     | P-256 key pairs, ECDH-ES header with apu/apv, Z, Concat KDF inputs and derived key |
| `rfc/rfc9449-ec-p256-thumbprint.json` | RFC 9449 4.2 (Figure 4), 6.1 (Figure 9) | EC P-256 public JWK and its stated RFC 7638 thumbprint (`jkt`)                     |

Notes:

- RFC 8037 A.6 does not state the recipient private key or a derived key.
  The recipient private key is Bob's key from RFC 7748 Section 6.1, the
  source A.6 draws on; no derived key is recorded (the Concat KDF is proven
  by RFC 7518 Appendix C).
- RFC 7638 itself only has an RSA example; the EC thumbprint comes from the
  RFC 9449 example, whose `jkt` covers `crv`, `kty`, `x` and `y`.

### Re-mirroring procedure

1. In an empty scratch directory with a scratch `GOPATH` and `GOMODCACHE`,
   `GOFLAGS=-modcacherw`, `GOSUMDB=sum.golang.org` and `GONOSUMDB` unset, run
   `go mod download -json github.com/konsulin-care/gateway-sdk-go@<version>`.
   The download is verified against the checksum database; record `Sum` and
   `Origin.Hash` from its output.
2. Copy the files above byte for byte from the module directory into a new
   `sdk-<version>/` directory (never overwrite an existing version in place).
3. Regenerate `MANIFEST.json` (`sha256` of every file) and update this README
   in the same commit, then run `mise run qc`.
