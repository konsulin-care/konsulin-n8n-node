/**
 * The Konsulin Trigger's webhook: a thin adapter from n8n to the pure
 * inbound pipeline (lib/inbound handleInbound). It reads the credential,
 * the parameters, the workflow settings and the exact request bytes,
 * runs the pipeline with the process-wide JWKS cache and replay state,
 * then answers:
 *
 * - a refusal or an immediate answer is written to the response here,
 *   with its constant body (`noWebhookResponse`, plus the item when the
 *   delivery was accepted);
 * - a deferred delivery returns the item only: n8n waits for the
 *   workflow to answer, or answers the static 500 itself.
 *
 * Every delivery is settled from the response's `finish`/`close` events,
 * so a delivery answered 429, 5xx or not at all is released for the
 * gateway's retry; one whose caller left while the pipeline ran starts no
 * workflow, since that retry will. Nothing escapes as an error except an unusable
 * response object; logs carry a reason code and the webhook id only.
 */
import { NodeOperationError } from 'n8n-workflow';
import type {
  IDataObject,
  INodeExecutionData,
  IWebhookFunctions,
  IWebhookResponseData,
} from 'n8n-workflow';

import { handleInbound } from '../../lib/inbound/handle-inbound';
import { BODIES, rejection } from '../../lib/inbound/outcome';
import type {
  InboundDeps,
  InboundEmit,
  InboundOutcome,
  InboundReason,
} from '../../lib/inbound/types';
import { getRateLimiter, getReplayState } from '../../lib/replay/registry';
import { CREDENTIAL_NAME, readGatewayCredential } from '../shared/credential-config';
import type { CredentialConfigErrorCode, GatewayCredential } from '../shared/credential-config';
import { gatewayKeyResolver } from '../shared/gateway-clients';
import { httpRequestTransport } from '../shared/transport';
import { isResponseLike, readInboundRequest, watchResponse, writeAnswer } from './respond';
import type { ResponseLike } from './respond';
import { readTriggerConfig, savesNoExecutions } from './trigger-config';

/** The parts of the n8n webhook context the trigger uses. */
export type TriggerContext = Pick<
  IWebhookFunctions,
  | 'getRequestObject'
  | 'getResponseObject'
  | 'getNodeParameter'
  | 'getCredentials'
  | 'getWorkflowSettings'
  | 'getNode'
  | 'logger'
> & {
  readonly helpers: Pick<IWebhookFunctions['helpers'], 'httpRequest' | 'prepareBinaryData'>;
};

/** Reasons the adapter itself answers 500 for, besides the pipeline's. */
type AdapterReason = CredentialConfigErrorCode | 'credential.unavailable';

/** An outcome to answer and log: the pipeline's, or the adapter's own 500. */
type TriggerOutcome = Omit<InboundOutcome, 'reason'> & {
  readonly reason: InboundReason | AdapterReason;
};

const INTERNAL_ERROR = {
  status: 500,
  contentType: 'application/json',
  body: BODIES.error,
} as const;

/** The adapter's own 500 with `reason`: nothing emitted, nothing to settle. */
function adapterRefusal(reason: AdapterReason): TriggerOutcome {
  return { ...rejection(500, 'internal.unexpected'), reason };
}

/** The response object, or an error when n8n gave none the trigger can write to. */
function responseOf(context: TriggerContext): ResponseLike {
  const response: unknown = context.getResponseObject();
  if (!isResponseLike(response)) {
    throw new NodeOperationError(context.getNode(), 'The HTTP response is not available');
  }
  return response;
}

const UNAVAILABLE = Symbol('credential unavailable');

/** The parsed credential, or why there is none. */
async function credentialOf(context: TriggerContext): Promise<GatewayCredential | AdapterReason> {
  const data = await context.getCredentials(CREDENTIAL_NAME).then(
    (value: unknown) => value,
    () => UNAVAILABLE,
  );
  if (data === UNAVAILABLE) return 'credential.unavailable';
  const read = readGatewayCredential(data);
  return read.ok ? read.config : read.error.code;
}

/** Reads everything the pipeline needs and runs it. */
async function evaluate(context: TriggerContext, receivedAt: number): Promise<TriggerOutcome> {
  const credential = await credentialOf(context);
  if (typeof credential === 'string') return adapterRefusal(credential);
  const config = readTriggerConfig(
    context,
    credential.partyId,
    savesNoExecutions(context.getWorkflowSettings()),
  );
  const request = await readInboundRequest(context.getRequestObject(), receivedAt);
  const transport = httpRequestTransport(context.helpers, credential.pins);
  const deps: InboundDeps = {
    resolveGatewayKey: gatewayKeyResolver(credential, transport, receivedAt),
    replay: getReplayState(credential.partyId, receivedAt),
    rateLimiter: getRateLimiter(credential.partyId),
    encPrivateKey: credential.encryptionKey,
    now: () => Date.now(),
  };
  return await handleInbound(request, config, deps);
}

/** The items to emit: the item JSON, and n8n binary data for binary `data`. */
async function itemsOf(context: TriggerContext, emit: InboundEmit): Promise<INodeExecutionData[]> {
  // The item is built from verified values only; it is plain JSON.
  const json = emit.json as unknown as IDataObject;
  if (emit.binary === undefined) return [{ json }];
  const data = await context.helpers.prepareBinaryData(
    emit.binary,
    undefined,
    'application/octet-stream',
  );
  return [{ json, binary: { data } }];
}

function log(context: TriggerContext, outcome: TriggerOutcome): void {
  const { reason, webhookId } = outcome;
  const fields = webhookId === undefined ? { reason } : { reason, webhookId };
  if (outcome.emit === undefined && reason !== 'replay.duplicate') {
    context.logger.warn('Konsulin Trigger refused a request', fields);
  } else {
    context.logger.info('Konsulin Trigger accepted a request', fields);
  }
}

/**
 * Runs the trigger on the request of `context` (see the module comment).
 *
 * @throws NodeOperationError only when n8n provides no usable response
 */
export async function runTriggerWebhook(context: TriggerContext): Promise<IWebhookResponseData> {
  const receivedAt = Date.now();
  const res = responseOf(context);
  const watch = watchResponse(res);
  const outcome: TriggerOutcome = await evaluate(context, receivedAt).catch(() =>
    rejection(500, 'internal.unexpected'),
  );
  watch.bind(outcome.settle);
  log(context, outcome);
  if (outcome.emit === undefined) {
    writeAnswer(res, outcome);
    return { noWebhookResponse: true };
  }
  // The caller left before the answer: the delivery is released for its retry, so no run now.
  if (watch.abandoned()) return { noWebhookResponse: true };
  const items = await itemsOf(context, outcome.emit).catch(() => undefined);
  if (items === undefined) {
    context.logger.warn('Konsulin Trigger refused a request', {
      reason: 'internal.unexpected',
      webhookId: outcome.webhookId,
    });
    writeAnswer(res, INTERNAL_ERROR);
    return { noWebhookResponse: true };
  }
  if (outcome.respond === 'deferred') return { workflowData: [items] };
  writeAnswer(res, outcome);
  return { noWebhookResponse: true, workflowData: [items] };
}
