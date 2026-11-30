/**
 * The invocation part of the trigger pipeline, after the delivery token
 * and the Webhook-Id header have been checked: local authorization, then
 * a preparation that may await (the result ticket's key), then one
 * synchronous block that ends by reserving the delivery.
 */
import { openBound } from '../envelope/open-bound';
import type { OpenedBound } from '../envelope/open-bound';
import type { ReplyContext, ReplyMode } from '../envelope/reply-context';
import { sealReplyHandle } from '../envelope/reply-handle';
import { nonceKey, nonceRetention, webhookIdRetention } from '../replay/retention';
import { verifyResultTicket } from '../tokens/result-ticket';
import type { GatewayTokenClaims } from '../tokens/verify';
import { authorizeInvocation } from './authorize';
import type { InvocationSettings } from './config';
import { decodeData } from './data-format';
import { isDone, reserve, settlerOf } from './dedupe';
import { parseInvocationBody } from './invocation-body';
import type { InvocationBody } from './invocation-body';
import { acceptance, duplicate } from './outcome';
import {
  capture,
  captureAsync,
  envelopeRefusal,
  refuse,
  replyRefusal,
  ticketRefusal,
} from './refusal';
import type { Captured } from './refusal';
import type { InboundDeps, InboundOutcome, InvocationMeta } from './types';

/** How long after arrival a sync reply may still be sent, in milliseconds. */
export const SYNC_REPLY_WINDOW_MS = 13_000;

/** A request whose delivery token verified. */
export interface VerifiedInvocation {
  readonly body: Buffer;
  readonly claims: GatewayTokenClaims;
  /** When the request arrived, in Unix milliseconds. */
  readonly receivedAt: number;
  readonly settings: InvocationSettings;
  readonly deps: InboundDeps;
}

/** A result ticket and how its verification ended. */
interface PendingTicket {
  readonly token: string;
  readonly result: Captured<GatewayTokenClaims>;
}

/** A verified result ticket and its expiry, in Unix SECONDS. */
interface VerifiedTicket {
  readonly token: string;
  readonly exp: number;
}

/** What may be computed before the synchronous block; failures are reported inside it. */
interface Prepared {
  /** The authorized service. */
  readonly service: string;
  /** The parsed body, or undefined for a body of the wrong shape. */
  readonly body: InvocationBody | undefined;
  /** The result ticket; undefined when the body carries none. */
  readonly ticket: PendingTicket | undefined;
}

/** The gateway-asserted metadata, optional claims only when present. */
function metaOf(
  claims: GatewayTokenClaims,
  mode: ReplyMode,
  service: string,
  receivedAt: number,
  reply: string,
): InvocationMeta {
  const { listingId, userRef, paymentId } = claims;
  return {
    kind: 'invocation',
    mode,
    webhookId: claims.webhookId,
    from: claims.sub,
    service,
    ...(listingId === undefined ? {} : { listingId }),
    ...(userRef === undefined ? {} : { userRef }),
    ...(paymentId === undefined ? {} : { paymentId }),
    receivedAt: new Date(receivedAt).toISOString(),
    reply,
  };
}

/**
 * The reply context: sync replies are due {@link SYNC_REPLY_WINDOW_MS}
 * after arrival; async replies go back through the gateway, with the
 * verified ticket and its expiry when the body carried one. It records
 * who answers the HTTP request: the trigger itself for async in
 * Respond-Immediately mode (`now`), else the workflow (`node`).
 */
function replyContext(
  body: InvocationBody,
  ticket: VerifiedTicket | undefined,
  verified: VerifiedInvocation,
  service: string,
): ReplyContext {
  const { claims, receivedAt } = verified;
  const common = { v: 1, to: claims.sub, service, webhookId: claims.webhookId } as const;
  if (body.mode === 'sync') {
    const deadline = receivedAt + SYNC_REPLY_WINDOW_MS;
    return { ...common, mode: 'sync', respond: 'node', deadline };
  }
  const respond = verified.settings.respond === 'immediately' ? 'now' : 'node';
  return ticket === undefined
    ? { ...common, mode: 'async', respond }
    : {
        ...common,
        mode: 'async',
        respond,
        resultTicket: ticket.token,
        resultTicketExp: ticket.exp,
      };
}

/** The verified ticket, or the refusal for a ticket that failed (401, or 503). */
function checkTicket(ticket: PendingTicket | undefined): VerifiedTicket | undefined {
  if (ticket === undefined) return undefined;
  const { result } = ticket;
  if (!result.ok) throw ticketRefusal(result.error);
  return { token: ticket.token, exp: result.value.exp };
}

/**
 * Everything before the synchronous block: authorization (step 5), the
 * body shape, and the result ticket, verified now because its key may
 * have to be fetched. Shape and ticket failures are only reported inside
 * the block, in the pipeline order.
 */
async function prepare(verified: VerifiedInvocation): Promise<Prepared> {
  const { claims, settings, deps } = verified;
  const service = authorizeInvocation(claims, settings, deps);
  const body = parseInvocationBody(verified.body, settings.accept);
  const token = body?.mode === 'async' ? body.resultTicket : undefined;
  if (token === undefined) return { service, body, ticket: undefined };
  const result = await captureAsync(
    verifyResultTicket({
      token,
      self: settings.partyId,
      webhookId: claims.webhookId,
      sender: claims.sub,
      resolveKey: deps.resolveGatewayKey,
      now: Math.floor(deps.now() / 1000),
    }),
  );
  return { service, body, ticket: { token, result } };
}

/**
 * The answer to a completed delivery: 200 duplicate for async, 409 for
 * sync. On a both trigger the body shape decides, and a body of neither
 * shape is refused as such.
 */
function duplicateAnswer(
  verified: VerifiedInvocation,
  body: InvocationBody | undefined,
): InboundOutcome {
  const { accept } = verified.settings;
  const mode = accept === 'both' ? body?.mode : accept;
  if (mode === undefined) refuse(400, 'body.shape');
  if (mode === 'sync') refuse(409, 'replay.duplicate');
  return duplicate(200, verified.claims.webhookId);
}

/** Opens the bound envelope from the token sub to us for the service (400, 409, 413). */
function openEnvelope(
  verified: VerifiedInvocation,
  envelope: string,
  service: string,
  nowMs: number,
): OpenedBound {
  const { claims, settings, deps } = verified;
  const opened = capture(() =>
    openBound({
      compact: envelope,
      privateKey: deps.encPrivateKey,
      expect: { from: claims.sub, to: settings.partyId, service },
      maxAgeSeconds: settings.maxAgeSeconds,
      now: Math.floor(nowMs / 1000),
      storeCreatedAt: Math.floor(deps.replay.createdAt / 1000),
    }),
  );
  if (!opened.ok) throw envelopeRefusal(opened.error);
  return opened.value;
}

/**
 * Step 6, with no await from start to end: the duplicate lookup, the
 * shape, the ticket, the bound envelope, the nonce, `data`, the reply
 * handle, then both reservations at once.
 */
function commit(verified: VerifiedInvocation, prepared: Prepared): InboundOutcome {
  const { claims, settings, deps } = verified;
  const { service, body } = prepared;
  const nowMs = deps.now();
  if (isDone(deps, claims.webhookId, nowMs)) return duplicateAnswer(verified, body);
  if (body === undefined) refuse(400, 'body.shape');
  const ticket = checkTicket(prepared.ticket);
  const opened = openEnvelope(verified, body.envelope, service, nowMs);
  const key = nonceKey(opened.from, opened.nonce);
  if (deps.replay.seen(key, nowMs)) refuse(400, 'envelope.nonce_replay');
  const data = decodeData(opened.data, settings.dataFormat);
  const context = replyContext(body, ticket, verified, service);
  const reply = capture(() => sealReplyHandle(context, deps.encPrivateKey, settings.partyId));
  if (!reply.ok) throw replyRefusal(reply.error);
  const reservation = reserve(
    deps,
    {
      webhookId: claims.webhookId,
      idUntil: webhookIdRetention(claims.exp, nowMs),
      nonce: { key, until: nonceRetention(settings.maxAgeSeconds, nowMs) },
    },
    nowMs,
  );
  const meta = metaOf(claims, body.mode, service, verified.receivedAt, reply.value);
  const emit =
    'binary' in data
      ? { json: { konsulin: meta }, binary: data.binary }
      : { json: { data: data.value, konsulin: meta } };
  const immediate = body.mode === 'async' && settings.respond === 'immediately';
  return acceptance(
    immediate ? 'immediately' : 'deferred',
    claims.webhookId,
    emit,
    settlerOf(deps, reservation),
  );
}

/**
 * Accepts an invocation: authorizes it, parses the body in the configured
 * shape, verifies the result ticket, opens the bound envelope, decodes
 * `data`, seals the reply handle and reserves the webhook id and nonce.
 * Sync replies, and async ones in respond-node mode, are deferred to the
 * workflow.
 */
export async function handleInvocation(verified: VerifiedInvocation): Promise<InboundOutcome> {
  return commit(verified, await prepare(verified));
}
