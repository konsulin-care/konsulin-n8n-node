import { NodeOperationError } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness, onlyJson } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { operation: 'respond' };
});

function itemFor(handle: string) {
  return { json: { konsulin: { reply: handle } } };
}

/** An async handle without a ticket (Respond needs none). */
function asyncHandle(): string {
  return harness.handle({ mode: 'async', deadline: undefined });
}

async function refusal(): Promise<NodeOperationError> {
  return await rejectionOf(harness.run(), NodeOperationError);
}

describe('Respond', () => {
  it.each([200, 402, 429, 503])('answers %i with an empty body', async (status) => {
    harness.parameters['status'] = status;
    harness.items = [itemFor(asyncHandle())];
    expect(onlyJson(await harness.run())).toEqual({ responded: status });
    // An empty Buffer and no headers: n8n writes it as is, adding no Content-Type.
    expect(harness.responses).toEqual([{ statusCode: status, headers: {}, body: Buffer.alloc(0) }]);
  });

  it('acknowledges with 200 by default, without calling the gateway', async () => {
    harness.items = [itemFor(harness.asyncHandle())];
    expect(onlyJson(await harness.run())).toEqual({ responded: 200 });
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('refuses a sync handle: sync invocations are answered by Send Result', async () => {
    harness.items = [itemFor(harness.handle())];
    const error = await refusal();
    expect(error.message).toBe(
      'Respond answers async invocations only; answer sync ones with Send Result',
    );
    expect(error.description).toBe('Reason: reply.respond_sync');
    expect(harness.responses).toEqual([]);
  });

  it('refuses a handle whose trigger already answered (Respond: Immediately)', async () => {
    harness.items = [
      itemFor(harness.handle({ mode: 'async', respond: 'now', deadline: undefined })),
    ];
    const error = await refusal();
    expect(error.message).toBe(
      'The Konsulin Trigger already answered this invocation (Respond: Immediately); nothing was sent',
    );
    expect(error.description).toBe('Reason: reply.already_answered');
    expect(harness.responses).toEqual([]);
  });

  it('refuses a status outside the four it offers', async () => {
    harness.parameters['status'] = '={{ 201 }}';
    harness.items = [itemFor(asyncHandle())];
    expect((await refusal()).message).toBe('Status must be 200, 402, 429 or 503');
    expect(harness.responses).toEqual([]);
  });

  it('refuses a handle this credential did not seal', async () => {
    harness.items = [itemFor('krh1.forged')];
    expect((await refusal()).description).toBe('Reason: reply.invalid');
  });

  it('answers one invocation once per run', async () => {
    const handle = asyncHandle();
    harness.items = [itemFor(handle), itemFor(handle)];
    harness.continueOnFail = true;
    const output = await harness.run();
    expect(output.map((item) => item.json['reason'] ?? item.json['responded'])).toEqual([
      200,
      'reply.answered',
    ]);
    expect(harness.responses).toHaveLength(1);
  });
});
