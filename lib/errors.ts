/**
 * Base class of every error raised by `lib/`. It carries a stable, dotted
 * reason code (for example `encoding.base64url`) and a constant message.
 * Messages never contain the input that failed: no token, key, ciphertext
 * or payload ever reaches an error, a log line or a response body.
 */
export class KonsulinError extends Error {
  /** Stable reason code, safe to log and to map onto a response status. */
  readonly code: string;

  /**
   * @param code - stable reason code
   * @param message - constant, input-free description of the failure
   */
  constructor(code: string, message: string) {
    super(message);
    this.name = new.target.name;
    this.code = code;
  }
}

/**
 * Runs `fn` and returns its result, or undefined when it throws. Callers
 * then throw their own coded error outside any catch block (n8n's lint
 * forbids throwing from one), and the original error, which may describe
 * the input, is dropped. `fn` must never return undefined on success.
 */
export function attempt<T>(fn: () => T): T | undefined {
  try {
    return fn();
  } catch {
    return undefined;
  }
}
