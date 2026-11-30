/**
 * The gateway-event part of the trigger pipeline (`ks-event+jwt`, a
 * verified pass-through), after the token and the Webhook-Id header have
 * been checked. Events carry no envelope and no nonce: the verified body
 * itself is emitted. Everything after the purpose check is synchronous.
 */
import { parseJsonObject } from '../encoding/json';
import { attempt } from '../errors';
import { webhookIdRetention } from '../replay/retention';
import type { GatewayTokenClaims } from '../tokens/verify';
import type { EventSettings } from './config';
import { isDone, reserve, settlerOf } from './dedupe';
import { acceptance, duplicate } from './outcome';
import { refuse } from './refusal';
import type { InboundDeps, InboundOutcome } from './types';

/** A request whose event token verified. */
export interface VerifiedEvent {
  readonly body: Buffer;
  readonly claims: GatewayTokenClaims;
  readonly settings: EventSettings;
  readonly deps: InboundDeps;
}

/**
 * Accepts a gateway event. In order: its purpose is one the trigger
 * accepts (403 `authz.purpose`); then, with no await, the duplicate
 * lookup (503 in flight, 202 duplicate when completed), the body is a
 * JSON object (400 `body.shape`), and the event id is reserved (503 when
 * the store is full). Answers 202 received at once.
 */
export function handleEvent(verified: VerifiedEvent): InboundOutcome {
  const { claims, settings, deps } = verified;
  const { webhookId, purpose } = claims;
  if (!settings.eventPurposes.includes(purpose)) refuse(403, 'authz.purpose');
  const nowMs = deps.now();
  if (isDone(deps, webhookId, nowMs)) return duplicate(202, webhookId);
  const event = attempt(() => parseJsonObject(verified.body));
  if (event === undefined) refuse(400, 'body.shape');
  const reservation = reserve(
    deps,
    { webhookId, idUntil: webhookIdRetention(claims.exp, nowMs) },
    nowMs,
  );
  const emit = {
    json: { event, konsulin: { kind: 'event', purpose, eventId: webhookId } },
  } as const;
  return acceptance('received', webhookId, emit, settlerOf(deps, reservation));
}
