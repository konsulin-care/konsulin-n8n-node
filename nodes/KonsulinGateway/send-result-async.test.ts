import { NodeApiError, NodeOperationError } from 'n8n-workflow';
import type { IHttpRequestOptions } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ACTION_WEBHOOK_ID, ActionHarness, onlyJson } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';
import { CALLER, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { gatewayErrorFault } from '../../test/mock-gateway/faults';

const RESULT_PATH = `/v1/webhooks/${ACTION_WEBHOOK_ID}/result`;

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { operation: 'sendResult' };
});

function itemFor(handle: string) {
  return { json: { result: { answer: 42 }, konsulin: { reply: handle } } };
}

/** The result POSTs the node sent, as n8n request options. */
function resultPosts(): IHttpRequestOptions[] {
  return harness.gatewayCalls.calls.filter((call) => call.url.endsWith(RESULT_PATH));
}

function headerOf(call: IHttpRequestOptions | undefined, name: string): unknown {
  return (call?.headers as Record<string, unknown> | undefined)?.[name];
}

async function refusal(): Promise<NodeOperationError> {
  return await rejectionOf(harness.run(), NodeOperationError);
}

describe('Send Result: async', () => {
  it('posts {"result": jwe} with the ticket and one Idempotency-Key, then reports accepted', async () => {
    harness.items = [itemFor(harness.asyncHandle())];
    expect(onlyJson(await harness.run())).toEqual({
      status: 'accepted',
      webhookId: ACTION_WEBHOOK_ID,
    });
    const [post] = resultPosts();
    expect(post?.method).toBe('POST');
    expect(headerOf(post, 'Idempotency-Key')).toMatch(/^[0-9a-f-]{36}$/);
    expect(headerOf(post, 'Content-Type')).toBe('application/json');
    const [recorded] = harness.mock.results;
    expect(JSON.parse((post?.body as Buffer).toString('utf8'))).toEqual({
      result: recorded?.result,
    });
    expect(recorded?.idempotencyKey).toBe(headerOf(post, 'Idempotency-Key'));
    expect(harness.responses).toEqual([]);
  });

  it("delivers a result that opens with the caller's key, from us to the caller", async () => {
    harness.items = [itemFor(harness.asyncHandle())];
    await harness.run();
    const wrapper = harness.openAtCaller(harness.mock.results[0]?.result ?? '');
    expect(wrapper).toMatchObject({ v: 1, from: SELF, to: CALLER, service: SERVICE });
    expect(Buffer.from(wrapper['data'] as string, 'base64').toString('utf8')).toBe('{"answer":42}');
  });

  it('retries a transient failure with the same key and identical bytes', async () => {
    harness.mock.inject({ path: RESULT_PATH }, [{ status: 503 }, { networkError: true }]);
    harness.items = [itemFor(harness.asyncHandle())];
    expect(onlyJson(await harness.run())['status']).toBe('accepted');
    const posts = resultPosts();
    expect(posts).toHaveLength(3);
    const keys = new Set(posts.map((post) => headerOf(post, 'Idempotency-Key')));
    const bodies = new Set(posts.map((post) => (post.body as Buffer).toString('base64')));
    expect(keys.size).toBe(1);
    expect(bodies.size).toBe(1);
    expect(harness.sleeps).toEqual([500, 1500]);
    expect(harness.mock.results).toHaveLength(1);
  });

  it('reports already_reported for a spent ticket after our own attempt failed in transit', async () => {
    harness.mock.inject({ path: RESULT_PATH }, [
      { networkError: true },
      gatewayErrorFault(401, 'GW-HOOK-007'),
    ]);
    harness.items = [itemFor(harness.asyncHandle())];
    expect(onlyJson(await harness.run())).toEqual({
      status: 'already_reported',
      webhookId: ACTION_WEBHOOK_ID,
    });
  });

  it('refuses a spent ticket on the first attempt (C4)', async () => {
    const handle = harness.asyncHandle();
    harness.items = [itemFor(handle)];
    await harness.run();
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('The gateway refused the request with status 401');
    expect(error.httpCode).toBe('401');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-HOOK-007');
    expect(harness.mock.resultFailures).toEqual(['jti_reused']);
  });

  it('reports an unknown outcome when no attempt got a final answer', async () => {
    harness.mock.inject({ path: RESULT_PATH }, [{ status: 502 }, { status: 503 }, { status: 504 }]);
    harness.items = [itemFor(harness.asyncHandle())];
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toMatch(/no final answer after 3 attempts; the outcome is unknown/);
    expect(error.httpCode).toBe('504');
  });

  it('never outputs the ticket or the JWE', async () => {
    const handle = harness.asyncHandle();
    harness.items = [itemFor(handle)];
    const text = JSON.stringify(await harness.run());
    const ticket = String(headerOf(resultPosts()[0], 'Authorization')).slice('Bearer '.length);
    expect(ticket.length).toBeGreaterThan(20);
    expect(text).not.toContain(ticket);
    expect(text).not.toContain(harness.mock.results[0]?.result);
  });
});

describe('Send Result: async refusals', () => {
  it('refuses an invocation without a result ticket before any request', async () => {
    harness.items = [itemFor(harness.handle({ mode: 'async', deadline: undefined }))];
    const error = await refusal();
    expect(error.message).toBe(
      'This async invocation carries no result ticket, so no result can be sent',
    );
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('refuses a ticket with less than 60 s left, locally', async () => {
    const exp = Math.floor(harness.clock.now / 1000) + 59;
    harness.items = [itemFor(harness.asyncHandle({ exp }))];
    const error = await refusal();
    expect(error.description).toBe('Reason: reply.ticket_expiring');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('still sends with exactly 60 s left', async () => {
    const exp = Math.floor(harness.clock.now / 1000) + 60;
    harness.items = [itemFor(harness.asyncHandle({ exp }))];
    expect(onlyJson(await harness.run())['status']).toBe('accepted');
  });

  it('refuses when the ticket nears expiry while the caller key is fetched', async () => {
    const exp = Math.floor(harness.clock.now / 1000) + 61;
    harness.mock.inject({ path: `/v1/parties/${CALLER}/jwks` }, [{ delayMs: 5000 }]);
    harness.items = [itemFor(harness.asyncHandle({ exp }))];
    expect((await refusal()).description).toBe('Reason: reply.ticket_expiring');
    expect(resultPosts()).toEqual([]);
  });

  it('refuses Quota Remaining on an async result', async () => {
    harness.parameters['quotaRemaining'] = '5';
    harness.items = [itemFor(harness.asyncHandle())];
    expect((await refusal()).message).toBe('Quota Remaining applies to sync results only');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });
});
