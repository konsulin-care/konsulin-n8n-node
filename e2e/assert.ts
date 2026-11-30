/**
 * Assertions and the check context of the smoke test. Failure messages
 * carry statuses, header values, counts and lengths only: never a token,
 * envelope, result or payload.
 */
import { randomBytes } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import type { MockGateway } from '../test/mock-gateway/mock-gateway';
import type { Caller, HttpReply } from './client';
import type { WorkflowKey } from './workflows';

/** What every check runs with. */
export interface E2eContext {
  /** The webhook URL of a workflow. */
  readonly url: (key: WorkflowKey) => string;
  readonly mock: MockGateway;
  readonly caller: Caller;
  /** Everything n8n has logged so far. */
  readonly logs: () => string;
}

/** One named check. */
export interface Check {
  readonly name: string;
  readonly run: (context: E2eContext) => Promise<void>;
}

/** A failed expectation. */
export class CheckFailure extends Error {}

/** Fails the check with `message` unless `condition` holds. */
export function expectThat(condition: boolean, message: string): asserts condition {
  if (!condition) throw new CheckFailure(message);
}

/** Expects the status and, when given, the exact body text (constant bodies only). */
export function expectAnswer(reply: HttpReply, status: number, body?: string): void {
  expectThat(reply.status === status, `status ${String(reply.status)}, expected ${String(status)}`);
  if (body === undefined) return;
  const text = reply.body.toString('utf8');
  expectThat(text === body, `body of ${String(reply.body.length)} bytes, expected ${body}`);
}

/** Expects a header to be exactly `value`, or absent for undefined. */
export function expectHeader(reply: HttpReply, name: string, value: string | undefined): void {
  const actual = reply.headers[name.toLowerCase()];
  const shown = actual === undefined ? 'absent' : JSON.stringify(actual);
  expectThat(actual === value, `${name} is ${shown}, expected ${value ?? 'absent'}`);
}

/** Expects deep equality of two values that hold no secrets. */
export function expectEqual(actual: unknown, expected: unknown, what: string): void {
  expectThat(isDeepStrictEqual(actual, expected), `${what} differs from what was expected`);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Polls `probe` until it returns a value, or fails after `timeoutMs`. */
export async function waitFor<T>(
  probe: () => T | undefined,
  timeoutMs: number,
  what: string,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = probe();
    if (value !== undefined) return value;
    if (Date.now() > deadline) throw new CheckFailure(`${what} did not arrive in time`);
    await sleep(250);
  }
}

/** Waits `ms` (for "nothing more happens" checks). */
export const settleFor = sleep;

/** A fresh webhook id for one check. */
export function webhookId(tag: string): string {
  return `wh-e2e-${tag}-${randomBytes(4).toString('hex')}`;
}

/** The requests the mock received on the echo route `/v1/echo/<tag>`. */
export function echoCount(mock: MockGateway, tag: string): number {
  return mock.requests.filter((entry) => entry.path === `/v1/echo/${tag}`).length;
}

/** How many result POSTs the mock received for `id`. */
export function resultPostCount(mock: MockGateway, id: string): number {
  const path = `/v1/webhooks/${id}/result`;
  return mock.requests.filter((entry) => entry.method === 'POST' && entry.path === path).length;
}

/** The result the mock accepted for `id`, once there is one. */
export function acceptedResult(mock: MockGateway, id: string): string | undefined {
  return mock.results.find((record) => record.webhookId === id)?.result;
}
