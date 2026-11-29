/**
 * The invocation part of the trigger pipeline, after the delivery token
 * and the Webhook-Id header have been checked.
 */
import { openBound } from '../envelope/open-bound';
import type { ReplyContext } from '../envelope/reply-context';
import { sealReplyHandle } from '../envelope/reply-handle';
import type { Reservation, SettleOutcome } from '../replay/replay-state';
import { nonceKey, nonceRetention, webhookIdRetention } from '../replay/retention';
import type { GatewayTokenClaims } from '../tokens/verify';
import { authorizeInvocation } from './authorize';
import type { InvocationSettings } from './config';
import { decodeData } from './data-format';
import { parseInvocationBody } from './invocation-body';
import { acceptance } from './outcome';
import { capture, refuse } from './refusal';
import type { InboundDeps, InboundOutcome, InvocationMeta } from './types';

/** A request whose delivery token verified. */
export interface VerifiedInvocation {
  readonly body: Buffer;
  readonly claims: GatewayTokenClaims;
  /** When the request arrived, in Unix milliseconds. */
  readonly receivedAt: number;
  readonly settings: InvocationSettings;
  readonly deps: InboundDeps;
}

/** The settle of an accepted delivery: never throws, even if the clock does. */
function settlerOf(deps: InboundDeps, reservation: Reservation): (outcome: SettleOutcome) => void {
  return (outcome) => {
    capture(() => {
      deps.replay.settle(reservation, outcome, deps.now());
    });
  };
}

/** The gateway-asserted metadata, optional claims only when present. */
function metaOf(
  claims: GatewayTokenClaims,
  service: string,
  receivedAt: number,
  reply: string,
): InvocationMeta {
  const { listingId, userRef, paymentId } = claims;
  return {
    kind: 'invocation',
    mode: 'async',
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
 * Accepts an invocation: authorizes it, parses the body, opens the bound envelope,
 * decodes `data`, seals the reply handle and reserves the webhook id and
 * nonce.
 */
export function handleInvocation(verified: VerifiedInvocation): InboundOutcome {
  const { claims, settings, deps } = verified;
  const { partyId } = settings;
  const service = authorizeInvocation(claims, settings, deps);
  const parsed = parseInvocationBody(verified.body);
  if (parsed === undefined) refuse(400, 'body.shape');
  const nowMs = deps.now();
  const opened = openBound({
    compact: parsed.envelope,
    privateKey: deps.encPrivateKey,
    expect: { from: claims.sub, to: partyId, service },
    maxAgeSeconds: settings.maxAgeSeconds,
    now: Math.floor(nowMs / 1000),
    storeCreatedAt: Math.floor(deps.replay.createdAt / 1000),
  });
  const data = decodeData(opened.data);
  const context: ReplyContext = {
    v: 1,
    to: claims.sub,
    service,
    webhookId: claims.webhookId,
    mode: 'async',
  };
  const reply = sealReplyHandle(context, deps.encPrivateKey, partyId);
  const result = deps.replay.accept(
    {
      webhookId: claims.webhookId,
      idUntil: webhookIdRetention(claims.exp, nowMs),
      nonce: {
        key: nonceKey(opened.from, opened.nonce),
        until: nonceRetention(settings.maxAgeSeconds, nowMs),
      },
    },
    nowMs,
  );
  if (result.kind !== 'ok') refuse(503, 'replay.full');
  const emit = {
    json: { data: data.value, konsulin: metaOf(claims, service, verified.receivedAt, reply) },
  };
  const how = settings.respond === 'immediately' ? 'immediately' : 'deferred';
  return acceptance(how, claims.webhookId, emit, settlerOf(deps, result.reservation));
}
