/**
 * Harness for Konsulin Trigger webhook tests: a mock gateway at a fresh
 * origin (its in-memory transport behind a fake `helpers.httpRequest`),
 * our generated party keys in the credential, typed fakes of the n8n
 * webhook context, and an EventEmitter-based fake HTTP response that
 * captures what the node writes. Deliveries are built like the inbound
 * harness: envelopes sealed to our X25519 key, tokens minted by the mock.
 */
import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

import { NodeHelpers } from 'n8n-workflow';
import type {
  IBinaryData,
  INode,
  INodeExecutionData,
  INodeParameters,
  IWebhookResponseData,
  IWorkflowSettings,
  Logger,
  NodeParameterValueType,
} from 'n8n-workflow';

import { triggerProperties } from '../../nodes/KonsulinTrigger/description';
import type { TriggerContext } from '../../nodes/KonsulinTrigger/webhook';
import { runTriggerWebhook } from '../../nodes/KonsulinTrigger/webhook';
import { createMockGateway } from '../mock-gateway/mock-gateway';
import type { DeliveryInput, EventInput } from '../mock-gateway/minters';
import { createTestParty } from '../mock-gateway/test-party';
import { credentialDataOf, uniqueOrigin } from './credential';
import { sealWrapper, wrapperMembers } from './envelope';
import { CALLER, SELF, SERVICE } from './gateway-tokens';
import { mockHttpRequestHelpers } from './n8n-http';

type Members = Record<string, unknown>;

/** The default webhook id of a delivery. */
export const TRIGGER_WEBHOOK_ID = 'wh-trigger-delivery';

/** Workflow settings that save no execution (what the trigger requires). */
export const NO_SAVING: IWorkflowSettings = Object.freeze({
  saveDataSuccessExecution: 'none',
  saveDataErrorExecution: 'none',
  saveManualExecutions: false,
});

/** An HTTP response the node writes into; the test then delivers or drops it. */
export class FakeResponse extends EventEmitter {
  statusCode = 200;
  headersSent = false;
  writableFinished = false;
  readonly headers: Record<string, string> = {};
  body: Buffer | undefined;

  setHeader(name: string, value: string): this {
    this.headers[name.toLowerCase()] = value;
    return this;
  }

  end(body?: Buffer): this {
    this.body = body ?? Buffer.alloc(0);
    this.headersSent = true;
    return this;
  }

  /** The body as text ('' when nothing was written). */
  get text(): string {
    return this.body?.toString('utf8') ?? '';
  }

  /** Answers now (as n8n or the action node would) and delivers it. */
  answer(status: number): void {
    this.statusCode = status;
    this.end(Buffer.alloc(0));
    this.deliver();
  }

  /** The whole response reached the client: finish, then close, as Node emits them. */
  deliver(): void {
    this.writableFinished = true;
    this.emit('finish');
    this.emit('close');
  }

  /** The connection dropped before the response completed. */
  drop(): void {
    this.emit('close');
  }
}

/** A request as express hands it to n8n nodes (only what the node may read). */
export interface FakeRequest {
  method: string;
  headers: Record<string, string | string[] | undefined>;
  rawBody?: Buffer;
  /** The parsed body n8n also offers; the node must never use it. */
  body?: unknown;
  readRawBody?: () => Promise<void>;
}

/** One logged line. */
export interface LogLine {
  readonly level: 'info' | 'warn' | 'error' | 'debug';
  readonly message: string;
  readonly meta: unknown;
}

/** What a webhook run returned and wrote. */
export interface TriggerRun {
  readonly result: IWebhookResponseData;
  readonly response: FakeResponse;
}

/** How to build a delivery request. */
export interface DeliveryOptions {
  readonly mode?: 'async' | 'sync';
  readonly webhookId?: string;
  readonly payload?: Buffer;
  readonly wrapper?: Members;
  readonly token?: Partial<DeliveryInput>;
  readonly headers?: Record<string, string | undefined>;
}

/** The trigger test harness; see the module comment. */
export class TriggerHarness {
  readonly origin = uniqueOrigin();
  readonly mock = createMockGateway({ origin: this.origin });
  /** Our party: the credential's keys. */
  readonly party = createTestParty(SELF);

  /** Our X25519 private key (opens the emitted reply handle). */
  get encPrivateKey(): KeyObject {
    const key = this.party.encPrivateKey;
    if (key === undefined) throw new Error('our party has no encryption key');
    return key;
  }

  credential: Members = credentialDataOf(this.party, {}, this.origin);
  parameters: INodeParameters = {
    kind: 'invocation',
    service: SERVICE,
    senderPolicy: 'allowlist',
    senders: CALLER,
    maxPerSenderPerMinute: 60,
    respond: 'immediately',
    maxAgeSeconds: 300,
    dataFormat: 'json',
    eventPurposes: ['service-result'],
  };
  settings: IWorkflowSettings = { ...NO_SAVING };
  readonly logs: LogLine[] = [];
  readonly binaries: Buffer[] = [];
  readonly gatewayCalls = mockHttpRequestHelpers(this.mock);
  /** When set, prepareBinaryData rejects with it. */
  binaryFailure: Error | undefined;

  readonly node: INode = {
    id: 'node-1',
    name: 'Konsulin Trigger',
    type: '@konsulin/n8n-nodes-konsulin.konsulinTrigger',
    typeVersion: 1,
    position: [0, 0],
    parameters: {},
  };

  /**
   * The parameters as n8n holds them for the node: defaults applied and
   * parameters hidden for the chosen mode left out (as in a Workflow).
   */
  effectiveParameters(): INodeParameters {
    const effective = NodeHelpers.getNodeParameters(
      triggerProperties,
      this.parameters,
      true,
      false,
      this.node,
      null,
    );
    if (effective === null) throw new Error('n8n returned no parameters');
    return effective;
  }

  /** The fake webhook context for one request and response. */
  context(request: unknown, response: unknown): TriggerContext {
    const parameters = this.effectiveParameters();
    const log =
      (level: LogLine['level']) =>
      (message: string, meta?: unknown): void => {
        this.logs.push({ level, message, meta });
      };
    const logger: Logger = {
      info: log('info'),
      warn: log('warn'),
      error: log('error'),
      debug: log('debug'),
    };
    const context: TriggerContext = {
      getRequestObject: () => request,
      getResponseObject: () => response,
      getNodeParameter: (name: string, fallback?: NodeParameterValueType) =>
        Object.hasOwn(parameters, name) ? (parameters[name] ?? null) : (fallback ?? null),
      getCredentials: <T extends object>(): Promise<T> => Promise.resolve(this.credential as T),
      getWorkflowSettings: () => this.settings,
      getNode: () => this.node,
      logger,
      helpers: {
        httpRequest: this.gatewayCalls.helpers.httpRequest,
        prepareBinaryData: (
          data: unknown,
          _path?: string,
          mimeType?: string,
        ): Promise<IBinaryData> => {
          if (this.binaryFailure !== undefined) return Promise.reject(this.binaryFailure);
          const bytes = data as Buffer;
          this.binaries.push(bytes);
          return Promise.resolve({ data: bytes.toString('base64'), mimeType: mimeType ?? '' });
        },
      },
    };
    return context;
  }

  /** Runs the trigger's webhook on `request` with a fresh fake response. */
  async run(request: unknown): Promise<TriggerRun> {
    const response = new FakeResponse();
    const result = await runTriggerWebhook(this.context(request, response));
    return { result, response };
  }

  /** A compact JWE of the default wrapper (fresh nonce) with overrides, sealed to us. */
  envelope(wrapper: Members = {}): string {
    const recipient = this.party.encPublicKey;
    if (recipient === undefined) throw new Error('our party has no encryption key');
    return sealWrapper(
      recipient,
      wrapperMembers({ nonce: randomBytes(16).toString('base64url'), ...wrapper }),
    );
  }

  /** A signed delivery from CALLER (async by default, no result ticket). */
  delivery(options: DeliveryOptions = {}): FakeRequest {
    const webhookId = options.webhookId ?? TRIGGER_WEBHOOK_ID;
    const payload = options.payload ?? Buffer.from('{"question":"ping"}');
    const envelope = this.envelope({ data: payload.toString('base64'), ...options.wrapper });
    const text = options.mode === 'sync' ? JSON.stringify(envelope) : JSON.stringify({ envelope });
    const rawBody = Buffer.from(text, 'utf8');
    const token = this.mock.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId,
      service: SERVICE,
      body: rawBody,
      ...options.token,
    });
    return this.#request(token, rawBody, webhookId, options.headers);
  }

  /** A signed gateway event. */
  event(overrides: Partial<EventInput> = {}): FakeRequest {
    const webhookId = overrides.webhookId ?? 'wh-trigger-event';
    const rawBody = Buffer.from('{"webhook_id":"wh-x","status":200}', 'utf8');
    const token = this.mock.mintEvent({
      aud: SELF,
      purpose: 'service-result',
      webhookId,
      body: rawBody,
      ...overrides,
    });
    return this.#request(token, rawBody, webhookId);
  }

  #request(
    token: string,
    rawBody: Buffer,
    webhookId: string,
    overrides: Record<string, string | undefined> = {},
  ): FakeRequest {
    const headers: FakeRequest['headers'] = {
      'content-type': 'application/json',
      authorization: `Bearer ${token}`,
      'webhook-id': webhookId,
      ...overrides,
    };
    for (const name of Object.keys(headers)) {
      if (headers[name] === undefined) Reflect.deleteProperty(headers, name);
    }
    return { method: 'POST', headers, rawBody, body: JSON.parse(rawBody.toString('utf8')) };
  }
}

/** The single item a run emitted (fails when there is none or several). */
export function emittedItem(run: TriggerRun): INodeExecutionData {
  const items = run.result.workflowData?.[0];
  if (items?.length !== 1 || items[0] === undefined) throw new Error('expected exactly one item');
  return items[0];
}
