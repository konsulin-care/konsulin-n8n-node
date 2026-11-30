import { GatewayError } from './errors';

/**
 * A positive safe-integer option (a duration or a count), or its default
 * when absent.
 *
 * @throws GatewayError `gateway.input` for any other value
 */
export function positiveIntegerOption(value: number | undefined, fallback: number): number {
  const chosen = value ?? fallback;
  if (!Number.isSafeInteger(chosen) || chosen < 1) throw new GatewayError('gateway.input');
  return chosen;
}
