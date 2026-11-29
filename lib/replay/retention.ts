/**
 * Retention and bounds of the in-process replay stores (decision record
 * "Dedupe"). Store times are Unix MILLISECONDS; token `exp` and the wrapper
 * max age arrive in seconds and are converted here.
 */

/** Most entries each replay store (webhook ids, nonces) holds. */
export const DEFAULT_REPLAY_CAPACITY = 100_000;

/** How long past token expiry a webhook id stays reserved: the 60 s skew. */
export const WEBHOOK_ID_EXP_GRACE_MS = 60_000;

/** Shortest time a webhook id stays reserved: 24 hours. */
export const WEBHOOK_ID_MIN_RETENTION_MS = 86_400_000;

/** Shortest time a (from, nonce) pair stays reserved: 10 minutes (SDKP-001). */
export const NONCE_MIN_RETENTION_MS = 600_000;

/** How long past the max age a nonce stays reserved: the 60 s iat future skew. */
export const NONCE_MAX_AGE_GRACE_MS = 60_000;

/**
 * When a webhook id reservation ends: max(exp + 60 s, now + 24 h).
 *
 * @param expSeconds - the delivery token `exp`, in Unix seconds
 * @param now - the current time, in Unix milliseconds
 * @returns the reservation end, in Unix milliseconds
 */
export function webhookIdRetention(expSeconds: number, now: number): number {
  return Math.max(expSeconds * 1000 + WEBHOOK_ID_EXP_GRACE_MS, now + WEBHOOK_ID_MIN_RETENTION_MS);
}

/**
 * When a (from, nonce) reservation ends: now + max(10 min, maxAge + 60 s),
 * which outlasts every wrapper the iat window could still accept.
 *
 * @param maxAgeSeconds - the trigger's wrapper freshness window, in seconds
 * @param now - the current time, in Unix milliseconds
 * @returns the reservation end, in Unix milliseconds
 */
export function nonceRetention(maxAgeSeconds: number, now: number): number {
  return now + Math.max(NONCE_MIN_RETENTION_MS, maxAgeSeconds * 1000 + NONCE_MAX_AGE_GRACE_MS);
}

/**
 * The nonce-store key of a (from, nonce) pair: a JSON array, so no
 * character in either value (NUL, quote, comma) can make two pairs collide.
 *
 * @param from - the authenticated sender
 * @param nonce - the wrapper nonce
 */
export function nonceKey(from: string, nonce: string): string {
  return JSON.stringify([from, nonce]);
}
