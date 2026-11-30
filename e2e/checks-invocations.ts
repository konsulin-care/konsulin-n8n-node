/**
 * Named checks of deliveries through real n8n: acceptance, dedupe, the
 * refusals, the responseNode fallback, sync replies and async results.
 */
import { CALLER, SELF, SERVICE } from '../test/helpers/gateway-tokens';
import {
  acceptedResult,
  echoCount,
  expectAnswer,
  expectEqual,
  expectHeader,
  expectThat,
  resultPostCount,
  settleFor,
  waitFor,
  webhookId,
} from './assert';
import type { Check, E2eContext } from './assert';
import { post } from './client';

/** The result every example's Build Result step computes for `marker`. */
function expectedResult(marker: string): unknown {
  return { answer: 'pong', received: { question: marker } };
}

/** Expects `jwe` to open at the caller, from us to the caller, holding `data`. */
function expectSealedForCaller(context: E2eContext, jwe: string, data: unknown): void {
  expectThat(jwe.split('.').length === 5, 'the result is not a compact JWE');
  const opened = context.caller.open(jwe);
  expectEqual(
    { from: opened.from, to: opened.to, service: opened.service },
    { from: SELF, to: CALLER, service: SERVICE },
    'the result wrapper binding',
  );
  expectEqual(opened.data, data, 'the result data');
}

const asyncAccepted: Check = {
  name: 'async-immediately-accepted-and-runs',
  run: async (context) => {
    const id = webhookId('accepted');
    const delivery = context.caller.invocation({ webhookId: id });
    const reply = await post(context.url('asyncImmediate'), delivery);
    expectAnswer(reply, 200, '{"status":"accepted"}');
    expectHeader(reply, 'content-type', 'application/json');
    const result = await waitFor(() => acceptedResult(context.mock, id), 20_000, 'the result');
    expectSealedForCaller(context, result, expectedResult(delivery.marker));
  },
};

const asyncDuplicate: Check = {
  name: 'async-duplicate-200-and-no-second-run',
  run: async (context) => {
    const id = webhookId('duplicate');
    const delivery = context.caller.invocation({ webhookId: id });
    expectAnswer(await post(context.url('asyncImmediate'), delivery), 200);
    await waitFor(() => acceptedResult(context.mock, id), 20_000, 'the first result');
    const retry = await post(context.url('asyncImmediate'), delivery);
    expectAnswer(retry, 200, '{"status":"duplicate"}');
    await settleFor(2000);
    expectThat(resultPostCount(context.mock, id) === 1, 'the duplicate ran the workflow again');
  },
};

const tampered: Check = {
  name: 'tampered-body-401',
  run: async (context) => {
    const id = webhookId('tampered');
    const delivery = context.caller.invocation({ webhookId: id });
    const body = Buffer.from(delivery.body.toString('utf8').replace('{', '{ '), 'utf8');
    expectAnswer(await post(context.url('asyncImmediate'), { ...delivery, body }), 401);
    await settleFor(500);
    expectThat(resultPostCount(context.mock, id) === 0, 'a tampered delivery ran the workflow');
  },
};

const wrongService: Check = {
  name: 'wrong-service-403',
  run: async (context) => {
    const delivery = context.caller.invocation({
      webhookId: webhookId('service'),
      token: { service: 'svc-other' },
    });
    expectAnswer(await post(context.url('asyncImmediate'), delivery), 403, '{"status":"rejected"}');
  },
};

const savingRefused: Check = {
  name: 'execution-saving-enabled-500',
  run: async (context) => {
    const delivery = context.caller.invocation({ webhookId: webhookId('saving') });
    expectAnswer(await post(context.url('saving'), delivery), 500, '{"status":"error"}');
  },
};

const silentRetry: Check = {
  name: 'silent-workflow-500-then-retry-runs',
  run: async (context) => {
    const delivery = context.caller.invocation({ webhookId: webhookId('silent'), ticket: false });
    expectAnswer(await post(context.url('silent'), delivery), 500, '');
    expectThat(echoCount(context.mock, 'silent') === 1, 'the silent workflow did not run once');
    // The 500 released the delivery: the gateway's retry runs again (not 503, not duplicate).
    expectAnswer(await post(context.url('silent'), delivery), 500, '');
    expectThat(echoCount(context.mock, 'silent') === 2, 'the retry after 500 did not run');
  },
};

const syncReply: Check = {
  name: 'sync-reply-200-application-jose',
  run: async (context) => {
    const delivery = context.caller.invocation({ webhookId: webhookId('sync'), mode: 'sync' });
    const reply = await post(context.url('sync'), delivery);
    expectAnswer(reply, 200);
    expectHeader(reply, 'content-type', 'application/jose');
    expectHeader(reply, 'x-quota-remaining', undefined);
    expectSealedForCaller(context, reply.body.toString('ascii'), expectedResult(delivery.marker));
  },
};

const syncQuota: Check = {
  name: 'sync-reply-x-quota-remaining',
  run: async (context) => {
    const delivery = context.caller.invocation({ webhookId: webhookId('quota'), mode: 'sync' });
    const reply = await post(context.url('syncQuota'), delivery);
    expectAnswer(reply, 200);
    expectHeader(reply, 'content-type', 'application/jose');
    expectHeader(reply, 'x-quota-remaining', '42');
  },
};

const syncLate: Check = {
  name: 'sync-missed-deadline-500-then-retry-runs',
  run: async (context) => {
    const delivery = context.caller.invocation({ webhookId: webhookId('late'), mode: 'sync' });
    const first = await post(context.url('syncLate'), delivery);
    expectAnswer(first, 500);
    expectThat(first.elapsedMs >= 13_000, 'the late reply failed before the deadline');
    expectThat(echoCount(context.mock, 'sync-late') === 1, 'the late workflow did not run once');
    const retry = await post(context.url('syncLate'), delivery);
    expectAnswer(retry, 500);
    expectThat(echoCount(context.mock, 'sync-late') === 2, 'the retry after 500 did not run');
  },
};

const asyncNode: Check = {
  name: 'async-node-respond-200-then-one-result',
  run: async (context) => {
    const id = webhookId('node');
    const delivery = context.caller.invocation({ webhookId: id });
    const reply = await post(context.url('asyncNode'), delivery);
    expectAnswer(reply, 200, '');
    expectHeader(reply, 'content-type', undefined);
    const result = await waitFor(() => acceptedResult(context.mock, id), 20_000, 'the result');
    expectSealedForCaller(context, result, expectedResult(delivery.marker));
    await settleFor(1000);
    expectThat(resultPostCount(context.mock, id) === 1, 'more than one result was posted');
  },
};

const respondStatus: Check = {
  name: 'respond-chosen-status-402-empty',
  run: async (context) => {
    const delivery = context.caller.invocation({ webhookId: webhookId('respond'), ticket: false });
    const reply = await post(context.url('respond402'), delivery);
    expectAnswer(reply, 402, '');
    expectHeader(reply, 'content-type', undefined);
  },
};

const event: Check = {
  name: 'gateway-event-202',
  run: async (context) => {
    const reply = await post(context.url('events'), context.caller.event(webhookId('event')));
    expectAnswer(reply, 202, '{"status":"received"}');
  },
};

/** The slow check, run alongside the others. */
export const SLOW_CHECKS: readonly Check[] = [syncLate];

/** The other delivery checks, in order. */
export const INVOCATION_CHECKS: readonly Check[] = [
  asyncAccepted,
  asyncDuplicate,
  tampered,
  wrongService,
  savingRefused,
  silentRetry,
  syncReply,
  syncQuota,
  asyncNode,
  respondStatus,
  event,
];
