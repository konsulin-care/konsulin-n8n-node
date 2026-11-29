import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { NOW } from '../../test/helpers/gateway-tokens';
import { TriggerHarness, emittedItem } from '../../test/helpers/trigger';
import type { FakeRequest } from '../../test/helpers/trigger';

let harness: TriggerHarness;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW * 1000);
  resetReplayRegistryForTests();
  harness = new TriggerHarness();
});

afterEach(() => {
  vi.useRealTimers();
});

/** The request without its raw body (as before n8n reads it), and those bytes. */
function unread(request: FakeRequest): { rest: FakeRequest; rawBody: Buffer } {
  const { rawBody } = request;
  if (rawBody === undefined) throw new Error('the delivery has no raw body');
  const rest = { ...request };
  Reflect.deleteProperty(rest, 'rawBody');
  return { rest, rawBody };
}

describe('Konsulin Trigger webhook: the exact request bytes', () => {
  it('verifies the raw body, whatever n8n parsed from it', async () => {
    const request: FakeRequest = { ...harness.delivery(), body: { envelope: 'something else' } };
    const run = await harness.run(request);
    expect(run.response.statusCode).toBe(200);
    expect(emittedItem(run).json['data']).toEqual({ question: 'ping' });
  });

  it('never falls back to the parsed body when the raw bytes were changed', async () => {
    const request = harness.delivery();
    const reformatted = Buffer.from(JSON.stringify(request.body, null, 2));
    const run = await harness.run({ ...request, rawBody: reformatted });
    expect(run.response.statusCode).toBe(401);
  });

  it('reads the body itself when n8n has not read it yet', async () => {
    const { rest, rawBody } = unread(harness.delivery());
    const request: FakeRequest = {
      ...rest,
      readRawBody: () => {
        request.rawBody = rawBody;
        return Promise.resolve();
      },
    };
    expect((await harness.run(request)).response.statusCode).toBe(200);
  });

  it('does not read an encoded body (it is refused without it)', async () => {
    const { rest } = unread(harness.delivery());
    let reads = 0;
    const request: FakeRequest = {
      ...rest,
      headers: { ...rest.headers, 'content-encoding': 'gzip' },
      readRawBody: () => {
        reads += 1;
        return Promise.resolve();
      },
    };
    expect((await harness.run(request)).response.statusCode).toBe(400);
    expect(reads).toBe(0);
  });

  it('refuses a body that cannot be read with 400', async () => {
    const { rest } = unread(harness.delivery());
    const request: FakeRequest = {
      ...rest,
      readRawBody: () => Promise.reject(new Error('aborted')),
    };
    const run = await harness.run(request);
    expect(run.response.statusCode).toBe(400);
    expect(harness.logs.at(-1)?.meta).toMatchObject({ reason: 'request.body_missing' });
  });

  it.each([
    ['no request at all', undefined],
    ['a request without headers or method', { rawBody: Buffer.from('{}') }],
    ['a request whose headers are not an object', { method: 'POST', headers: 'x' }],
  ])('refuses %s with 400', async (_label, request) => {
    expect((await harness.run(request)).response.statusCode).toBe(400);
  });
});
