/**
 * The mock's `POST /v1/webhooks/{id}/result` (ticket path). The Bearer
 * must be a ks-result+jwt from this gateway for that webhook, unexpired
 * (60 s skew), else 401 GW-HOOK-007. An Idempotency-Key is required (400).
 * The same key with byte-identical body replays the stored 202 with
 * `Idempotent-Replay: true` for 24 h; a different body is 422 GW-HOOK-008.
 * The body must be `{"result": <non-empty string>}` (400). A ticket jti is
 * single-use: spent under another key it is 401 GW-HOOK-007. Success is
 * 202 `{"status":"accepted"}` and records the result.
 */
import { createHash } from 'node:crypto';

import { attempt } from '../../lib/errors';
import { parseCompactJws } from '../../lib/jws/compact';
import { verifyEd25519 } from '../../lib/jws/verify';
import type { GatewayKeyRing } from './gateway-keys';
import { bearerToken, errorResponse, jsonResponse, parseJsonBody } from './http';
import type { MockRequest, MockResponse } from './http';

/** A result the endpoint accepted. */
export interface RecordedResult {
  readonly webhookId: string;
  readonly result: string;
  readonly idempotencyKey: string;
  readonly jti: string;
}

/** Why a ticket was refused (recorded for assertions, never sent). */
export type TicketFailure =
  | 'bearer'
  | 'malformed'
  | 'alg'
  | 'typ'
  | 'kid'
  | 'signature'
  | 'claims'
  | 'iss'
  | 'purpose'
  | 'webhook_id'
  | 'expired'
  | 'jti_reused';

interface StoredReply {
  readonly bodySha256: string;
  readonly response: MockResponse;
  readonly untilMs: number;
}

/** Idempotent replays are kept this long, in milliseconds (24 h). */
export const IDEMPOTENCY_RETENTION_MS = 86_400_000;
const SKEW_SECONDS = 60;

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');

/** The result endpoint's state: spent jtis, stored replies and accepted results. */
export class ResultEndpoint {
  readonly #keys: GatewayKeyRing;
  readonly #spentJtis = new Set<string>();
  readonly #replies = new Map<string, StoredReply>();
  readonly records: RecordedResult[] = [];
  readonly failures: TicketFailure[] = [];

  constructor(keys: GatewayKeyRing) {
    this.#keys = keys;
  }

  /** Verifies the ticket for `webhookId`; returns its jti, or the refusal reason. */
  #verifyTicket(
    request: MockRequest,
    webhookId: string,
    nowSeconds: number,
  ): { jti: string } | { reason: TicketFailure } {
    const token = bearerToken(request);
    if (token === undefined) return { reason: 'bearer' };
    const jws = attempt(() => parseCompactJws(token));
    if (jws === undefined) return { reason: 'malformed' };
    if (jws.alg !== 'EdDSA') return { reason: 'alg' };
    if (jws.header['typ'] !== 'ks-result+jwt') return { reason: 'typ' };
    const kid = jws.header['kid'];
    const key = typeof kid === 'string' ? this.#keys.publicKeyFor(kid) : undefined;
    if (key === undefined) return { reason: 'kid' };
    if (!verifyEd25519(jws.signingInput, jws.signature, key)) return { reason: 'signature' };
    const { iss, purpose, jti, exp } = jws.payload;
    if (typeof jti !== 'string' || jti === '' || typeof exp !== 'number') {
      return { reason: 'claims' };
    }
    if (iss !== 'gateway') return { reason: 'iss' };
    if (purpose !== 'webhook-result') return { reason: 'purpose' };
    if (jws.payload['webhook_id'] !== webhookId) return { reason: 'webhook_id' };
    if (nowSeconds > exp + SKEW_SECONDS) return { reason: 'expired' };
    return { jti };
  }

  /** The stored reply for this key, dropping it once its 24 h are over. */
  #storedReply(slot: string, nowMs: number): StoredReply | undefined {
    const stored = this.#replies.get(slot);
    if (stored !== undefined && nowMs >= stored.untilMs) {
      this.#replies.delete(slot);
      return undefined;
    }
    return stored;
  }

  /** Handles one result POST for `webhookId` at `nowMs`. */
  handle(webhookId: string, request: MockRequest, nowMs: number): MockResponse {
    const verified = this.#verifyTicket(request, webhookId, Math.floor(nowMs / 1000));
    if ('reason' in verified) {
      this.failures.push(verified.reason);
      return errorResponse(401, 'GW-HOOK-007', 'result ticket rejected');
    }
    const key = request.headers['idempotency-key'];
    if (key === undefined || key === '') {
      return errorResponse(400, 'MOCK-IDEMPOTENCY-KEY', 'idempotency key required');
    }
    const slot = JSON.stringify([webhookId, key]);
    const bodySha256 = sha256(request.body);
    const stored = this.#storedReply(slot, nowMs);
    if (stored !== undefined) {
      if (stored.bodySha256 !== bodySha256) {
        return errorResponse(422, 'GW-HOOK-008', 'idempotency key reused with another body');
      }
      const { status, headers, body } = stored.response;
      return { status, headers: { ...headers, 'idempotent-replay': 'true' }, body };
    }
    const parsed = parseJsonBody(request.body);
    const result = isRecord(parsed) ? parsed['result'] : undefined;
    if (typeof result !== 'string' || result === '') {
      return errorResponse(400, 'MOCK-BAD-REQUEST', 'bad request');
    }
    if (this.#spentJtis.has(verified.jti)) {
      this.failures.push('jti_reused');
      return errorResponse(401, 'GW-HOOK-007', 'result ticket already used');
    }
    this.#spentJtis.add(verified.jti);
    this.records.push({ webhookId, result, idempotencyKey: key, jti: verified.jti });
    const response = jsonResponse(202, { status: 'accepted' });
    this.#replies.set(slot, { bodySha256, response, untilMs: nowMs + IDEMPOTENCY_RETENTION_MS });
    return response;
  }
}
