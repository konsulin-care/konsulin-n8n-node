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
