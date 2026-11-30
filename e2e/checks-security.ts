/**
 * Named checks of the TLS pins over real TLS (trigger and action node
 * requests through n8n's own request helper) and of n8n's logs.
 */
import { echoCount, expectAnswer, expectThat, webhookId } from './assert';
import type { Check } from './assert';
import { post } from './client';

const pinCorrect: Check = {
  name: 'tls-pin-correct-action-request-reaches-gateway',
  run: async (context) => {
    const delivery = context.caller.invocation({ webhookId: webhookId('pin-ok'), ticket: false });
    // 200 needs the trigger's JWKS fetch and the Signed Request, both pinned, to succeed.
    expectAnswer(await post(context.url('pinOk'), delivery), 200, '');
    expectThat(echoCount(context.mock, 'pin-ok') === 1, 'the pinned request did not arrive');
  },
};

const pinWrongAction: Check = {
  name: 'tls-pin-wrong-action-request-fails',
  run: async (context) => {
    const id = webhookId('pin-wrong');
    const delivery = context.caller.invocation({ webhookId: id, ticket: false });
    expectAnswer(await post(context.url('pinWrongAction'), delivery), 500);
    expectThat(echoCount(context.mock, 'pin-wrong') === 0, 'a request with a wrong pin was sent');
  },
};

const pinWrongTrigger: Check = {
  name: 'tls-pin-wrong-trigger-jwks-503',
  run: async (context) => {
    const delivery = context.caller.invocation({ webhookId: webhookId('pin-trigger') });
    const reply = await post(context.url('pinWrongTrigger'), delivery);
    expectAnswer(reply, 503, '{"status":"unavailable"}');
  },
};

/** Reason codes the checks above must have left in n8n's logs. */
const EXPECTED_REASONS = ['token.body_hash', 'authz.service', 'accepted'];

const logs: Check = {
  name: 'logs-carry-reasons-and-no-secrets',
  run: (context) => {
    const text = context.logs();
    for (const reason of EXPECTED_REASONS) {
      expectThat(text.includes(`"reason":"${reason}"`), `the logs lack the reason ${reason}`);
    }
    const results = context.mock.results.map((record) => record.result);
    const leaked = [...context.caller.sent, ...results].filter((value) => text.includes(value));
    expectThat(leaked.length === 0, `${String(leaked.length)} sent secret(s) appear in the logs`);
    for (const marker of ['krh1.', 'PRIVATE KEY', 'Bearer ']) {
      expectThat(!text.includes(marker), 'the logs hold key, token or reply-handle material');
    }
    return Promise.resolve();
  },
};

/** The TLS checks, in order. */
export const TLS_CHECKS: readonly Check[] = [pinCorrect, pinWrongAction, pinWrongTrigger];

/** Runs last, once every other check has logged. */
export const LOG_CHECKS: readonly Check[] = [logs];
