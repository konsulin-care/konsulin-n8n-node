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

/** How far ahead of the clock a wrapper iat may be, in seconds. */
export const IAT_FUTURE_SKEW_SECONDS = 60;

/** Clock skew allowed against the replay store's creation time, in seconds. */
export const RESTART_SKEW_SECONDS = 60;

/** Longest nonce accepted, in UTF-8 bytes (the SDK counts Go string bytes). */
export const MAX_NONCE_BYTES = 64;

/**
 * Longest encoded `data` accepted, in characters (decision C2), checked
 * before decoding. A canonical text of this length decodes to at most
 * {@link MAX_DATA_BYTES} in either alphabet.
 */
export const MAX_DATA_CHARS = 524_288;

/** Largest decoded `data` accepted, in bytes (decision C2: 384 KiB). */
export const MAX_DATA_BYTES = 393_216;

/** Random bytes in a sealed nonce (128 bits, 22 base64url characters). */
export const NONCE_BYTES = 16;
