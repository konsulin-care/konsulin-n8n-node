import type { NodeOperationError } from 'n8n-workflow';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { NOW } from '../helpers/gateway-tokens';
import { ExampleWorkflow } from './runner';

let workflow: ExampleWorkflow;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW * 1000);
  resetReplayRegistryForTests();
  workflow = new ExampleWorkflow('sync-reply.json');
});

afterEach(() => {
  vi.useRealTimers();
});

describe('examples/sync-reply.json', () => {
  it('is answered by the workflow (responseNode)', () => {
    expect(workflow.responseMode()).toBe('responseNode');
  });

  it('answers 200 with exactly application/jose and a JWE only the caller opens', async () => {
    const run = await workflow.send(
      workflow.invocation({ webhookId: 'wh-wf-sync', mode: 'sync', ticket: false }),
    );
    expect(run).toMatchObject({ status: 200, contentType: 'application/jose', executed: true });
    expect(run.text.split('.')).toHaveLength(5);
    expect(workflow.openAtCaller(run.text)).toEqual({
      from: 'pty-test-provider',
      to: 'pty-test-caller',
      service: 'svc-test',
      data: { answer: 'pong', received: { question: 'ping' } },
    });
    expect(run.output('Send Result')).toEqual([{ status: 'sent', webhookId: 'wh-wf-sync' }]);
  });

  it('refuses the retry of an answered call with 409', async () => {
    const request = workflow.invocation({ webhookId: 'wh-wf-sync-retry', mode: 'sync' });
    await workflow.send(request);
    const retry = await workflow.send(request);
    expect(retry).toMatchObject({ status: 409, text: '{"status":"rejected"}', executed: false });
  });

  it('answers 500 past the deadline, and runs the retry again', async () => {
    const request = workflow.invocation({ webhookId: 'wh-wf-sync-late', mode: 'sync' });
    workflow.beforeNode('Send Result', () => {
      vi.setSystemTime(Date.now() + 13_001);
    });
    const late = await workflow.send(request);
    expect(late).toMatchObject({ status: 500, executed: true });
    expect((late.error as NodeOperationError).description).toBe('Reason: reply.deadline');
    workflow.beforeNode('Send Result', undefined);
    const retry = await workflow.send(request);
    expect(retry).toMatchObject({ status: 200, contentType: 'application/jose', executed: true });
  });

  it('refuses an async body on the sync trigger with 400', async () => {
    const run = await workflow.send(
      workflow.invocation({ webhookId: 'wh-wf-shape', token: { claims: { mode: 'sync' } } }),
    );
    expect(run).toMatchObject({ status: 400, executed: false });
  });
});
