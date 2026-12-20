/**
 * Harness for lib/inbound tests: a mock gateway (per-run keys) behind a
 * real GatewayJwksCache, our generated X25519 encryption key pair,
 * a replay state started an hour before the test clock, and builders for
 * signed async, sync and event requests. Envelopes are sealed with the
 * independent JWE helper, so any wrapper (valid or not) can be sent.
 */
import { randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { GatewayJwksCache } from '../../lib/gateway/jwks-cache';
import { handleInbound } from '../../lib/inbound/handle-inbound';
import type {
  InboundConfig,
  InboundDeps,
  InboundOutcome,
  InboundRequest,
} from '../../lib/inbound/types';
import { FixedWindowRateLimiter } from '../../lib/replay/rate-limiter';
import { ReplayState } from '../../lib/replay/replay-state';
import { MOCK_ORIGIN, createMockGateway } from '../mock-gateway/mock-gateway';
import type { MockGateway } from '../mock-gateway/mock-gateway';
import type { DeliveryInput, EventInput, ResultTicketInput } from '../mock-gateway/minters';
import { sealWrapper, wrapperMembers } from './envelope';
import { CALLER, NOW, SELF, SERVICE } from './gateway-tokens';
import { x25519Pair } from './jwe';

type Members = Record<string, unknown>;

/** The test clock, in Unix milliseconds (the SDK golden time). */
export const T0 = NOW * 1000;
/** When the harness replay state was created: one hour before T0. */
export const STARTED = T0 - 3_600_000;
/** The default webhook id of a delivery. */
export const WEBHOOK_ID = 'wh-test-delivery';

/** A valid async trigger config (allowlist of CALLER), with overrides; undefined removes. */
export function inboundConfig(overrides: Members = {}): InboundConfig {
  const members: Members = {
    partyId: SELF,
    accept: 'invocation',
    service: SERVICE,
    senderPolicy: { mode: 'allowlist', senders: [CALLER] },
    respond: 'immediately',
    dataFormat: 'json',
    eventPurposes: ['service-result'],
    executionSavingDisabled: true,
    ...overrides,
  };
  for (const name of Object.keys(members)) {
    if (members[name] === undefined) Reflect.deleteProperty(members, name);
  }
  return members as unknown as InboundConfig;
}

/** How to build an invocation request; every part can be replaced. */
export interface InvocationOptions {
  /** Body shape; default async. */
  readonly mode?: 'async' | 'sync';
  readonly webhookId?: string;
  /** Wrapper member overrides (undefined removes); the nonce is fresh by default. */
  readonly wrapper?: Members;
  /** The compact JWE to send instead of a sealed wrapper. */
  readonly envelope?: string;
  /** Async: a ticket string, false for none, or minting overrides. */
  readonly ticket?: string | false | Partial<ResultTicketInput>;
  /** The exact body to send instead (bytes, text, or a JSON value). */
  readonly body?: unknown;
  /** Delivery token overrides. */
  readonly token?: Partial<DeliveryInput>;
  /** Header overrides; undefined removes a header. */
  readonly headers?: Readonly<Record<string, string | readonly string[] | undefined>>;
}

/** How to build an event request. */
export interface EventOptions {
  readonly webhookId?: string;
  readonly purpose?: string;
  /** The exact body (bytes, text, or a JSON value); default a JSON object. */
  readonly body?: unknown;
  readonly token?: Partial<EventInput>;
}

/** A fresh 22-character base64url nonce (16 random bytes). */
export function freshNonce(): string {
  return randomBytes(16).toString('base64url');
}

function bodyBytes(body: unknown): Buffer {
  if (Buffer.isBuffer(body)) return body;
  return Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
}

function signedRequest(
  token: string,
  body: Buffer,
  webhookId: string,
  receivedAt: number,
  overrides: InvocationOptions['headers'] = {},
): InboundRequest {
  const headers: Record<string, string | readonly string[] | undefined> = {
    'content-type': 'application/json',
    authorization: `Bearer ${token}`,
    'webhook-id': webhookId,
    ...overrides,
  };
  for (const name of Object.keys(headers)) {
    if (headers[name] === undefined) Reflect.deleteProperty(headers, name);
  }
  return { method: 'POST', headers, rawBody: body, receivedAt };
}

/** The inbound test harness; see the module comment. */
export class InboundHarness {
  readonly clock = { now: T0 };
  readonly mock: MockGateway = createMockGateway({ nowMs: () => this.clock.now });
  /** Our X25519 key pair (the credential's encryption key). */
  readonly encKeys = x25519Pair();
  readonly cache = new GatewayJwksCache({
    gatewayOrigin: MOCK_ORIGIN,
    transport: this.mock.transport,
  });
  replay = new ReplayState({ createdAt: STARTED });
  readonly limiter = new FixedWindowRateLimiter();

  /** Our X25519 private key. */
  get encPrivateKey(): KeyObject {
    return this.encKeys.privateKey;
  }

  /** The dependencies for a request arriving now, with overrides. */
  deps(overrides: Partial<InboundDeps> = {}): InboundDeps {
    return {
      resolveGatewayKey: this.cache.resolverAt(this.clock.now),
      replay: this.replay,
      rateLimiter: this.limiter,
      encPrivateKey: this.encPrivateKey,
      now: () => this.clock.now,
      ...overrides,
    };
  }

  /** Runs the pipeline with the default config plus overrides. */
  run(
    request: InboundRequest,
    config: Members = {},
    deps: Partial<InboundDeps> = {},
  ): Promise<InboundOutcome> {
    return handleInbound(request, inboundConfig(config), this.deps(deps));
  }

  /** A compact JWE of the default wrapper (fresh nonce) with overrides, sealed to us. */
  envelope(wrapper: Members = {}): string {
    const members = wrapperMembers({ nonce: freshNonce(), ...wrapper });
    return sealWrapper(this.encKeys.publicKey, members);
  }

  /** A result ticket for a delivery, minted by the mock gateway. */
  ticket(overrides: Partial<ResultTicketInput> = {}): string {
    return this.mock.mintResultTicket({
      aud: SELF,
      sub: CALLER,
      webhookId: WEBHOOK_ID,
      ...overrides,
    });
  }

  /** A signed invocation request from CALLER (async by default). */
  invocation(options: InvocationOptions = {}): InboundRequest {
    const webhookId = options.webhookId ?? WEBHOOK_ID;
    const envelope = options.envelope ?? this.envelope(options.wrapper);
    const body = bodyBytes(
      options.body === undefined
        ? this.#invocationBody(options, envelope, webhookId)
        : options.body,
    );
    const token = this.mock.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId,
      service: SERVICE,
      body,
      ...options.token,
    });
    return signedRequest(token, body, webhookId, this.clock.now, options.headers);
  }

  /** A signed gateway event request. */
  event(options: EventOptions = {}): InboundRequest {
    const webhookId = options.webhookId ?? 'wh-test-event';
    const body = bodyBytes(
      options.body === undefined
        ? { webhook_id: WEBHOOK_ID, status: 200, body: 'done' }
        : options.body,
    );
    const token = this.mock.mintEvent({
      aud: SELF,
      purpose: options.purpose ?? 'service-result',
      webhookId,
      body,
      ...options.token,
    });
    return signedRequest(token, body, webhookId, this.clock.now);
  }

  #invocationBody(options: InvocationOptions, envelope: string, webhookId: string): unknown {
    if (options.mode === 'sync') return JSON.stringify(envelope);
    const { ticket } = options;
    if (ticket === false) return { envelope };
    const resultTicket =
      typeof ticket === 'string' ? ticket : this.ticket({ webhookId, ...(ticket ?? {}) });
    return { envelope, result_ticket: resultTicket };
  }
}
