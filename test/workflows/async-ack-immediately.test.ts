import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { resetReplayRegistryForTests } from '../../lib/replay/registry';
import { NOW } from '../helpers/gateway-tokens';
import { ExampleWorkflow } from './runner';

let workflow: ExampleWorkflow;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW * 1000);
  resetReplayRegistryForTests();
  workflow = new ExampleWorkflow('async-ack-immediately.json');
});

afterEach(() => {
  vi.useRealTimers();
});

describe('examples/async-ack-immediately.json', () => {
  it('uses n8n responseMode responseNode yet is answered 200 by the trigger itself', () => {
    expect(workflow.responseMode()).toBe('responseNode');
  });

  it('accepts a delivery with 200 at once, then runs and posts the result', async () => {
    const run = await workflow.send(workflow.invocation({ webhookId: 'wh-wf-accepted' }));
    expect(run).toMatchObject({
      status: 200,
      contentType: 'application/json',
      text: '{"status":"accepted"}',
      executed: true,
      error: undefined,
    });
    expect(run.output('Send Result')).toEqual([
      { status: 'accepted', webhookId: 'wh-wf-accepted' },
    ]);
    const [result, ...others] = workflow.resultsFor('wh-wf-accepted');
    expect(others).toEqual([]);
    expect(workflow.openAtCaller(result ?? '')).toEqual({
      from: 'pty-test-provider',
      to: 'pty-test-caller',
      service: 'svc-test',
      data: { answer: 'pong', received: { question: 'ping' } },
    });
  });

  it('answers a repeated delivery 200 duplicate and runs nothing', async () => {
    const request = workflow.invocation({ webhookId: 'wh-wf-duplicate' });
    await workflow.send(request);
    const retry = await workflow.send(request);
    expect(retry).toMatchObject({ status: 200, text: '{"status":"duplicate"}', executed: false });
    expect(workflow.resultsFor('wh-wf-duplicate')).toHaveLength(1);
  });

  it('refuses a body changed under its token with 401 and runs nothing', async () => {
    const request = workflow.invocation({ webhookId: 'wh-wf-tampered' });
    const run = await workflow.send(ExampleWorkflow.tampered(request));
    expect(run).toMatchObject({ status: 401, text: '{"status":"rejected"}', executed: false });
    expect(workflow.mock.results).toEqual([]);
  });

  it('refuses a delivery for another service with 403', async () => {
    const run = await workflow.send(
      workflow.invocation({ webhookId: 'wh-wf-service', token: { service: 'svc-other' } }),
    );
    expect(run).toMatchObject({ status: 403, text: '{"status":"rejected"}', executed: false });
  });

  it('refuses a sender outside the allowlist with 403', async () => {
    const run = await workflow.send(
      workflow.invocation({ webhookId: 'wh-wf-sender', token: { sub: 'pty-test-other' } }),
    );
    expect(run).toMatchObject({ status: 403, executed: false });
  });

  it('refuses every delivery (500) once the workflow may save executions', async () => {
    workflow.settings = { executionOrder: 'v1' };
    const run = await workflow.send(workflow.invocation({ webhookId: 'wh-wf-saving' }));
    expect(run).toMatchObject({ status: 500, text: '{"status":"error"}', executed: false });
  });
});
