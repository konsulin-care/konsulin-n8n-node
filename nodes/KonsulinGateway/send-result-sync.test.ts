import { NodeOperationError } from 'n8n-workflow';
import type { IN8nHttpFullResponse } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ACTION_WEBHOOK_ID, ActionHarness, onlyJson } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';
import { CALLER, SELF, SERVICE } from '../../test/helpers/gateway-tokens';

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { operation: 'sendResult' };
});

/** One item with a reply handle and a result. */
function itemFor(handle: string) {
  return { json: { result: { answer: 42 }, konsulin: { reply: handle } } };
}

/** The only response the node sent. */
function onlyResponse(): IN8nHttpFullResponse {
  expect(harness.responses).toHaveLength(1);
  return harness.responses[0] as IN8nHttpFullResponse;
}

async function refusal(): Promise<NodeOperationError> {
  return await rejectionOf(harness.run(), NodeOperationError);
}

describe('Send Result: sync', () => {
  it('answers 200 with the JWE as raw bytes and exactly application/jose', async () => {
    harness.items = [itemFor(harness.handle())];
    const json = onlyJson(await harness.run());
    expect(json).toEqual({ status: 'sent', webhookId: ACTION_WEBHOOK_ID });
    const response = onlyResponse();
    expect(response.statusCode).toBe(200);
    expect(response.headers).toEqual({ 'content-type': 'application/jose' });
    // n8n 2.49 writes a Buffer body with res.end, so no charset is added on the wire.
    expect(Buffer.isBuffer(response.body)).toBe(true);
    expect((response.body as Buffer).toString('ascii')).toMatch(
      /^[\w-]+\.\.[\w-]+\.[\w-]+\.[\w-]+$/,
    );
  });

  it("answers with a result only the caller's key opens, from us to the caller", async () => {
    harness.items = [itemFor(harness.handle())];
    await harness.run();
    const wrapper = harness.openAtCaller((onlyResponse().body as Buffer).toString('ascii'));
    expect(wrapper).toMatchObject({ v: 1, from: SELF, to: CALLER, service: SERVICE });
    expect(Buffer.from(wrapper['data'] as string, 'base64').toString('utf8')).toBe('{"answer":42}');
  });

  it('never outputs the JWE or the handle', async () => {
    const handle = harness.handle();
    harness.items = [itemFor(handle)];
    const text = JSON.stringify(await harness.run());
    expect(text).not.toContain(handle);
    expect(text).not.toContain((onlyResponse().body as Buffer).toString('ascii'));
  });

  it('still answers at the deadline itself', async () => {
    harness.items = [itemFor(harness.handle({ deadline: harness.clock.now }))];
    expect(onlyJson(await harness.run())['status']).toBe('sent');
  });

  it('refuses past the deadline without answering or calling the gateway', async () => {
    harness.items = [itemFor(harness.handle({ deadline: harness.clock.now - 1 }))];
    const error = await refusal();
    expect(error.message).toBe(
      'The sync reply deadline (13 seconds after arrival) has passed; nothing was sent',
    );
    expect(error.description).toBe('Reason: reply.deadline');
    expect(harness.responses).toEqual([]);
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('refuses when the deadline passes while the caller key is fetched', async () => {
    harness.mock.inject({ path: `/v1/parties/${CALLER}/jwks` }, [{ delayMs: 5000 }]);
    harness.items = [itemFor(harness.handle({ deadline: harness.clock.now + 3000 }))];
    expect((await refusal()).description).toBe('Reason: reply.deadline');
    expect(harness.responses).toEqual([]);
  });

  it('answers one sync invocation once per run', async () => {
    const handle = harness.handle();
    harness.items = [itemFor(handle), itemFor(handle)];
    harness.continueOnFail = true;
    const output = await harness.run();
    expect(output.map((item) => item.json)).toEqual([
      { status: 'sent', webhookId: ACTION_WEBHOOK_ID },
      { error: 'This invocation was already answered in this run', reason: 'reply.answered' },
    ]);
    expect(harness.responses).toHaveLength(1);
  });
});

describe('Send Result: X-Quota-Remaining', () => {
  it('sends a digits-only value as X-Quota-Remaining', async () => {
    harness.parameters['quotaRemaining'] = '1234';
    harness.items = [itemFor(harness.handle())];
    await harness.run();
    expect(onlyResponse().headers).toEqual({
      'content-type': 'application/jose',
      'x-quota-remaining': '1234',
    });
  });

  it('takes the value from an expression', async () => {
    harness.parameters['quotaRemaining'] = '={{ $json.left }}';
    harness.items = [{ json: { ...itemFor(harness.handle()).json, left: 7 } }];
    await harness.run();
    expect(onlyResponse().headers['x-quota-remaining']).toBe('7');
  });

  it.each(['-1', '4.2', ' 7', '7 ', 'abc', '1e3', '0x10', '1234567890123456789'])(
    'refuses %j without answering',
    async (value) => {
      harness.parameters['quotaRemaining'] = value;
      harness.items = [itemFor(harness.handle())];
      const error = await refusal();
      expect(error.message).toBe('Quota Remaining must be 1 to 18 digits, or empty');
      expect(harness.responses).toEqual([]);
    },
  );
});
