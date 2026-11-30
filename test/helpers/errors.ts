import type { KonsulinError } from '../../lib/errors';

/** Runs `fn` and returns what it threw; fails when it returns normally. */
export function thrownBy(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to throw');
}

/**
 * Runs `fn`, requires it to throw an instance of `type` (a KonsulinError
 * subclass) and returns the error's reason code.
 */
export function errorCode(
  fn: () => unknown,
  type: abstract new (...args: never[]) => KonsulinError,
): string {
  const error = thrownBy(fn);
  if (!(error instanceof type)) {
    throw new Error(`expected ${type.name}, got ${String(error)}`, { cause: error });
  }
  return error.code;
}

/**
 * Awaits `promise`, requires it to reject with an instance of `type` (a
 * KonsulinError subclass, or any Error class such as n8n's node errors)
 * and returns that error.
 */
export async function rejectionOf<E extends Error>(
  promise: Promise<unknown>,
  type: abstract new (...args: never[]) => E,
): Promise<E> {
  const outcome = await promise.then(
    () => ({ rejected: false as const }),
    (reason: unknown) => ({ rejected: true as const, reason }),
  );
  if (!outcome.rejected) throw new Error('expected the promise to reject');
  if (!(outcome.reason instanceof type)) {
    throw new Error(`expected ${type.name}, got ${String(outcome.reason)}`, {
      cause: outcome.reason,
    });
  }
  return outcome.reason;
}
