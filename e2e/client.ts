/**
 * The calling side of the smoke test: an HTTP client for n8n's webhooks
 * (exact body bytes, nothing re-serialized), and a caller that builds what
 * the gateway would deliver: an envelope sealed by the caller to our
 * party with the production sealer, wrapped in the async or sync body,
 * under a delivery token minted by the mock gateway. Every token, envelope
 * and payload marker it makes is remembered, so the run can prove none of
 * them reached n8n's logs.
 */
import { randomBytes } from 'node:crypto';
import { request } from 'node:http';
import type { IncomingHttpHeaders } from 'node:http';

import { sealBound } from '../lib/envelope/seal-bound';
import { referenceOpen } from '../test/helpers/jwe';
import type { MockGateway } from '../test/mock-gateway/mock-gateway';
import type { DeliveryInput } from '../test/mock-gateway/minters';
import type { TestParty } from '../test/mock-gateway/test-party';
import { CALLER, SELF, SERVICE } from '../test/helpers/gateway-tokens';

/** An HTTP answer. */
export interface HttpReply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: Buffer;
  /** Wall-clock time from request to the end of the answer, in milliseconds. */
  readonly elapsedMs: number;
}

/** A request for a webhook: exact body bytes and headers. */
export interface WebhookRequest {
  readonly body: Buffer;
  readonly headers: Readonly<Record<string, string>>;
}

/** POSTs `request` to `url` and reads the whole answer. */
export function post(url: string, webhook: WebhookRequest, timeoutMs = 60_000): Promise<HttpReply> {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const headers = { ...webhook.headers, 'content-length': String(webhook.body.length) };
    const client = request(url, { method: 'POST', headers, timeout: timeoutMs }, (response) => {
      const chunks: Buffer[] = [];
      response.on('data', (chunk: Buffer) => chunks.push(chunk));
      response.on('end', () => {
        resolve({
          status: response.statusCode ?? 0,
          headers: response.headers,
          body: Buffer.concat(chunks),
          elapsedMs: Date.now() - started,
        });
      });
      response.on('error', reject);
    });
    client.on('timeout', () =>
      client.destroy(new Error(`no answer within ${String(timeoutMs)} ms`)),
    );
    client.on('error', reject);
    client.end(webhook.body);
  });
}

/** What an invocation carries. */
export interface InvocationOptions {
  readonly webhookId: string;
  readonly mode?: 'async' | 'sync';
  /** Async only: carry a result ticket (default true). */
  readonly ticket?: boolean;
  readonly token?: Partial<DeliveryInput>;
}

/** A sealed result opened at the caller. */
export interface OpenedResult {
  readonly from: unknown;
  readonly to: unknown;
  readonly service: unknown;
  readonly data: unknown;
}

/** The caller party and the gateway between it and n8n. */
export class Caller {
  /** Everything secret-shaped this caller sent: tokens, envelopes, payload markers. */
  readonly sent: string[] = [];
  readonly #mock: MockGateway;
  readonly #provider: TestParty;
  readonly #caller: TestParty;

  constructor(mock: MockGateway, provider: TestParty, caller: TestParty) {
    this.#mock = mock;
    this.#provider = provider;
    this.#caller = caller;
  }

  /** The payload `{"question":"ping-<marker>"}` of a fresh invocation, and its marker. */
  #payload(): { payload: Buffer; marker: string } {
    const marker = `ping-${randomBytes(12).toString('hex')}`;
    return { payload: Buffer.from(JSON.stringify({ question: marker })), marker };
  }

  /** A signed invocation from CALLER to us; returns the request and the payload marker. */
  invocation(options: InvocationOptions): WebhookRequest & { marker: string } {
    const { webhookId, mode = 'async' } = options;
    const recipient = this.#provider.encPublicKey;
    if (recipient === undefined) throw new Error('our party has no encryption key');
    const { payload, marker } = this.#payload();
    const envelope = sealBound({
      payload,
      from: CALLER,
      to: SELF,
      service: SERVICE,
      recipient: { kid: 'pty-test-provider-enc', publicKey: recipient },
      now: Math.floor(Date.now() / 1000),
    });
    const withTicket = mode === 'async' && options.ticket !== false;
    const ticket = withTicket
      ? this.#mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId })
      : undefined;
    const shape =
      mode === 'sync'
        ? envelope
        : ticket === undefined
          ? { envelope }
          : { envelope, result_ticket: ticket };
    const body = Buffer.from(JSON.stringify(shape), 'utf8');
    const token = this.#mock.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId,
      service: SERVICE,
      body,
      ...options.token,
    });
    this.sent.push(token, envelope, marker, ...(ticket === undefined ? [] : [ticket]));
    const headers = {
      'content-type': 'application/json',
      authorization: `Bearer ${token}`,
      'webhook-id': webhookId,
    };
    return { body, headers, marker };
  }

  /** A signed gateway event (`service-result`). */
  event(webhookId: string): WebhookRequest {
    const body = Buffer.from(JSON.stringify({ webhook_id: webhookId, status: 200 }), 'utf8');
    const token = this.#mock.mintEvent({ aud: SELF, purpose: 'service-result', webhookId, body });
    this.sent.push(token);
    const headers = {
      'content-type': 'application/json',
      authorization: `Bearer ${token}`,
      'webhook-id': webhookId,
    };
    return { body, headers };
  }

  /** Opens a sealed result with the caller's private key alone. */
  open(jwe: string): OpenedResult {
    const key = this.#caller.encPrivateKey;
    if (key === undefined) throw new Error('the caller has no encryption key');
    const text = referenceOpen(jwe, key).plaintext.toString('utf8');
    const wrapper = JSON.parse(text) as Record<string, unknown>;
    const data = Buffer.from(String(wrapper['data']), 'base64').toString('utf8');
    const { from, to, service } = wrapper;
    return { from, to, service, data: JSON.parse(data) as unknown };
  }
}
