/**
 * How gateway answers are classified, and the bounded retry schedule. 2xx
 * is success; 402 is a terminal payment-required answer; 429 and 5xx (and
 * failures in transit) are retried; everything else, including 1xx and
 * redirects (never followed), is terminal.
 */
import { isJsonObject, ownMember, parseJsonObject } from '../encoding/json';
import { attempt } from '../errors';

/** What the client does with an answer of a given status. */
export type StatusClass = 'ok' | 'payment_required' | 'retry' | 'terminal';

/** Most attempts per logical request (the first one plus two retries). */
export const MAX_ATTEMPTS = 3;

/** Backoff before attempt 2 and before attempt 3, in milliseconds. */
export const RETRY_DELAYS_MS: readonly number[] = Object.freeze([500, 1500]);

/** Waits the given number of milliseconds (injected: `lib/` never uses timers). */
export type Sleep = (ms: number) => Promise<void>;

/** Gateway error codes are short identifiers: anything else is ignored. */
const ERROR_CODE = /^[A-Za-z0-9._:-]{1,64}$/;

/** Classifies an HTTP status; a status that is not an integer from 100 to 599 is terminal. */
export function classifyStatus(status: number): StatusClass {
  if (!Number.isInteger(status) || status < 100 || status > 599) return 'terminal';
  if (status >= 200 && status <= 299) return 'ok';
  if (status === 402) return 'payment_required';
  if (status === 429 || status >= 500) return 'retry';
  return 'terminal';
}

/** True for 429 and 5xx: the statuses retried with backoff. */
export function isRetryableStatus(status: number): boolean {
  return classifyStatus(status) === 'retry';
}

/**
 * The `error.code` of a gateway error envelope (`{"error":{"code",
 * "message","request_id"}}`), or undefined when the body is not such an
 * envelope or the code is not a short identifier. The message and request
 * id are never read.
 */
export function parseErrorCode(body: Uint8Array): string | undefined {
  const document = attempt(() => parseJsonObject(body));
  if (document === undefined) return undefined;
  const error = ownMember(document, 'error');
  if (!isJsonObject(error)) return undefined;
  const code = ownMember(error, 'code');
  return typeof code === 'string' && ERROR_CODE.test(code) ? code : undefined;
}

/**
 * Runs `run` for attempt 1, 2 and 3, sleeping {@link RETRY_DELAYS_MS}
 * before attempts 2 and 3, until it returns a value (a final answer). Its
 * throws end the loop. Returns undefined when every attempt asked for a
 * retry.
 */
export async function withRetries<T>(
  sleep: Sleep,
  run: (attempt: number) => Promise<T | undefined>,
): Promise<T | undefined> {
  for (const [index, delayMs] of [0, ...RETRY_DELAYS_MS].entries()) {
    if (index > 0) await sleep(delayMs);
    const result = await run(index + 1);
    if (result !== undefined) return result;
  }
  return undefined;
}
