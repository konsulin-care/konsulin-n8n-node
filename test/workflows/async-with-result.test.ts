import { NodeOperationError } from 'n8n-workflow';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { NOW } from '../helpers/gateway-tokens';
import { ExampleWorkflow } from './runner';

let workflow: ExampleWorkflow;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW * 1000);
  resetReplayRegistryForTests();
  workflow = new ExampleWorkflow('async-with-result.json');
});

afterEach(() => {
  vi.useRealTimers();
});

describe('examples/async-with-result.json', () => {
  it('is answered by the workflow (responseNode)', () => {
    expect(workflow.responseMode()).toBe('responseNode');
  });

  it('acknowledges with Respond: 200, an empty body and no Content-Type', async () => {
    const run = await workflow.send(workflow.invocation({ webhookId: 'wh-wf-ack' }));
    expect(run).toMatchObject({ status: 200, text: '', executed: true, error: undefined });
    expect(run.contentType).toBeUndefined();
    expect(run.output('Acknowledge')).toEqual([{ responded: 200 }]);
  });

  it('then posts exactly one result, which only the caller opens', async () => {
    const run = await workflow.send(workflow.invocation({ webhookId: 'wh-wf-result' }));
    expect(run.output('Send Result')).toEqual([{ status: 'accepted', webhookId: 'wh-wf-result' }]);
    const results = workflow.resultsFor('wh-wf-result');
    expect(results).toHaveLength(1);
    expect(workflow.openAtCaller(results[0] ?? '')).toMatchObject({
      from: 'pty-test-provider',
      to: 'pty-test-caller',
      data: { answer: 'pong', received: { question: 'ping' } },
    });
  });

  it('answers the retry of an acknowledged delivery 200 duplicate, posting nothing more', async () => {
    const request = workflow.invocation({ webhookId: 'wh-wf-ack-retry' });
    await workflow.send(request);
    const retry = await workflow.send(request);
    expect(retry).toMatchObject({ status: 200, text: '{"status":"duplicate"}', executed: false });
    expect(workflow.resultsFor('wh-wf-ack-retry')).toHaveLength(1);
  });

  it('keeps the acknowledgement when Send Result then fails (no result ticket)', async () => {
    const run = await workflow.send(
      workflow.invocation({ webhookId: 'wh-wf-no-ticket', ticket: false }),
    );
    expect(run).toMatchObject({ status: 200, text: '', executed: true });
    expect(run.error).toBeInstanceOf(NodeOperationError);
    expect((run.error as NodeOperationError).description).toBe('Reason: reply.no_ticket');
    expect(workflow.mock.results).toEqual([]);
  });
});
