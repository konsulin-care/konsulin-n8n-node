/**
 * Constants of the bound-envelope wrapper (gateway "Bound Envelope", SDK
 * SDKP-001): the JSON object `{v, from, to, service, iat, nonce, data}`
 * sealed as the JWE plaintext. Times are Unix seconds.
 */

/** The only wrapper version sealed and accepted. */
export const BOUND_VERSION = 1;

/** Freshness window applied when the caller sets none, in seconds. */
export const DEFAULT_MAX_AGE_SECONDS = 300;

/** Widest freshness window a caller may set, in seconds. */
export const MAX_MAX_AGE_SECONDS = 900;
