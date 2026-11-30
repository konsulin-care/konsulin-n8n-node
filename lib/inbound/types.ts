/**
 * Types of the inbound pipeline (lib/inbound): what the trigger adapter
 * passes in (request, configuration, dependencies) and the outcome it
 * gets back. Times are Unix MILLISECONDS unless a name says otherwise.
 */
import type { KeyObject } from 'node:crypto';

import type { JsonObject } from '../encoding/json';
import type { EnvelopeErrorCode } from '../envelope/errors';
import type { ReplyMode } from '../envelope/reply-context';
import type { FixedWindowRateLimiter } from '../replay/rate-limiter';
import type { ReplayState, SettleOutcome } from '../replay/replay-state';
import type { TokenErrorCode } from '../tokens/errors';
import type { GatewayKeyResolver } from '../tokens/verify';

/** Request headers as Node gives them: lower-case names, repeated ones as arrays. */
export type InboundHeaders = Readonly<Record<string, string | readonly string[] | undefined>>;

/** One HTTP request as the trigger received it. */
export interface InboundRequest {
  readonly method: string;
  readonly headers: InboundHeaders;
  /** The exact request bytes (never decompressed); undefined when there were none. */
  readonly rawBody: Buffer | undefined;
  /** When the request arrived, in Unix milliseconds. */
  readonly receivedAt: number;
}

/** What the trigger accepts: one invocation mode (C5), both by body shape, or events. */
export type AcceptMode = 'async' | 'sync' | 'both' | 'event';

/** Who may invoke: an explicit, non-empty allowlist of party ids, or any sender. */
export type SenderPolicy =
  { readonly mode: 'allowlist'; readonly senders: readonly string[] } | { readonly mode: 'any' };

/** How an accepted async invocation is answered: by the trigger at once, or by the workflow. */
export type RespondMode = 'immediately' | 'node';

/** How the decrypted `data` is emitted: parsed JSON, UTF-8 text, or bytes. */
export type DataFormat = 'json' | 'text' | 'binary';

/** The trigger configuration, as the adapter reads it from the node. */
export interface InboundConfig {
  /** Our party id: the only accepted audience. */
  readonly partyId: string;
  readonly accept: AcceptMode;
  /** Invocations: the only accepted `service` claim. */
  readonly service?: string;
  /** Invocations: the sender policy. */
  readonly senderPolicy: SenderPolicy;
  /** Invocations: per-sender limit per minute; 0 or absent disables it. */
  readonly maxPerSenderPerMinute?: number;
  /** Async only (required there); sync and both ignore it and answer from the workflow. */
  readonly respond?: RespondMode;
  /** Wrapper freshness window in SECONDS, 1 to 900; default 300. */
  readonly maxAgeSeconds?: number;
  readonly dataFormat: DataFormat;
  /** Events: the purposes accepted (a non-empty subset of the four event purposes). */
  readonly eventPurposes: readonly string[];
  /** True only when the workflow saves no successful, failed or manual execution. */
  readonly executionSavingDisabled: boolean;
}

/** The replay state methods the pipeline uses (a `ReplayState`). */
export type InboundReplay = Pick<
  ReplayState,
  'createdAt' | 'lookup' | 'seen' | 'accept' | 'settle'
>;

/** The services the pipeline depends on. */
export interface InboundDeps {
  /** Gateway signing keys by kid, e.g. `GatewayJwksCache.resolverAt(receivedAt)`. */
  readonly resolveGatewayKey: GatewayKeyResolver;
  /** The replay state of `partyId`. */
  readonly replay: InboundReplay;
  /** The per-sender rate limiter of `partyId`. */
  readonly rateLimiter: Pick<FixedWindowRateLimiter, 'allow'>;
  /** The credential's X25519 private key. */
  readonly encPrivateKey: KeyObject;
  /** The clock, in Unix milliseconds. */
  readonly now: () => number;
}

/** Gateway-asserted metadata of an accepted invocation. */
export interface InvocationMeta {
  readonly kind: 'invocation';
  readonly mode: ReplyMode;
  readonly webhookId: string;
  /** The authenticated sender (gateway-asserted, not an authorization). */
  readonly from: string;
  readonly service: string;
  readonly listingId?: string;
  readonly userRef?: string;
  readonly paymentId?: string;
  /** When the request arrived, ISO 8601. */
  readonly receivedAt: string;
  /** The opaque, authenticated reply handle for the Konsulin Gateway node. */
  readonly reply: string;
}

/** The item of an invocation; `data` is absent for the binary format. */
export interface InvocationItem {
  readonly data?: unknown;
  readonly konsulin: InvocationMeta;
}

/** Metadata of an accepted gateway event. */
export interface EventMeta {
  readonly kind: 'event';
  readonly purpose: string;
  /** The event token's `webhook_id`. */
  readonly eventId: string;
}

/** The item of a gateway event: its verified body, passed through. */
export interface EventItem {
  readonly event: JsonObject;
  readonly konsulin: EventMeta;
}

/** What the trigger emits: one item, and the bytes of binary `data` to attach. */
export interface InboundEmit {
  readonly json: InvocationItem | EventItem;
  readonly binary?: Buffer;
}

/** Token rule names, as ticket reasons (`ticket.signature` for `token.signature`). */
type TicketReason = `ticket.${TokenErrorCode extends `token.${infer Rule}` ? Rule : never}`;

/** The reason code of an outcome: safe to log; never carries request content. */
export type InboundReason =
  | 'accepted'
  | 'received'
  | 'replay.duplicate'
  | 'executions.saving_enabled'
  | 'config.invalid'
  | 'internal.received_at'
  | 'internal.unexpected'
  | 'request.method'
  | 'request.content_type'
  | 'request.content_encoding'
  | 'request.body_missing'
  | 'request.too_large'
  | 'auth.bearer'
  | 'auth.webhook_id_header'
  | TokenErrorCode
  | 'token.webhook_id_shape'
  | 'authz.service'
  | 'authz.sender'
  | 'authz.rate_limited'
  | 'authz.purpose'
  | 'replay.in_flight'
  | 'replay.full'
  | 'body.shape'
  | TicketReason
  | EnvelopeErrorCode
  | 'envelope.nonce_replay'
  | 'data.json'
  | 'data.utf8'
  | 'reply.too_large';

/**
 * The pipeline's answer. `respond: 'now'` means the adapter writes
 * `status`, `body` and `contentType`; `deferred` means the workflow
 * answers, and `status` (500) is what the adapter's static fallback must
 * be if it never does. `settle` reports the status finally sent (or
 * `aborted`) so the replay state keeps or releases the delivery; it is a
 * no-op for rejections and never throws.
 */
export interface InboundOutcome {
  readonly status: number;
  /** A constant JSON text: never request content. */
  readonly body: string;
  readonly contentType: 'application/json';
  readonly reason: InboundReason;
  /** The verified `webhook_id`, once the token has verified. */
  readonly webhookId?: string;
  /** The item to emit; only on acceptance. */
  readonly emit?: InboundEmit;
  readonly respond: 'now' | 'deferred';
  readonly settle: (outcome: SettleOutcome) => void;
}
