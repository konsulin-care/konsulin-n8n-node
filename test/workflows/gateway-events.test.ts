import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { NOW } from '../helpers/gateway-tokens';
import { ExampleWorkflow } from './runner';

let workflow: ExampleWorkflow;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW * 1000);
  resetReplayRegistryForTests();
  workflow = new ExampleWorkflow('gateway-events.json');
});

afterEach(() => {
  vi.useRealTimers();
});

describe('examples/gateway-events.json', () => {
  it('is answered 202 by the trigger itself (onReceived)', () => {
    expect(workflow.responseMode()).toBe('onReceived');
  });

  it('answers 202 received and passes the verified event through', async () => {
    const run = await workflow.send(workflow.event({ webhookId: 'wh-wf-event' }));
    expect(run).toMatchObject({
      status: 202,
      contentType: 'application/json',
      text: '{"status":"received"}',
      executed: true,
    });
    expect(run.output('Handle Event')).toEqual([
      {
        event: { webhook_id: 'wh-x', status: 200 },
        konsulin: { kind: 'event', purpose: 'service-result', eventId: 'wh-wf-event' },
      },
    ]);
  });

  it('answers a repeated event 202 duplicate and runs nothing', async () => {
    const request = workflow.event({ webhookId: 'wh-wf-event-twice' });
    await workflow.send(request);
    const retry = await workflow.send(request);
    expect(retry).toMatchObject({ status: 202, text: '{"status":"duplicate"}', executed: false });
  });

  it('refuses a purpose it does not accept with 403', async () => {
    const run = await workflow.send(
      workflow.event({ webhookId: 'wh-wf-purpose', purpose: 'payment-required' }),
    );
    expect(run).toMatchObject({ status: 403, executed: false });
  });

  it('refuses an invocation token with 401', async () => {
    const run = await workflow.send(workflow.invocation({ webhookId: 'wh-wf-not-event' }));
    expect(run).toMatchObject({ status: 401, executed: false });
  });
});
