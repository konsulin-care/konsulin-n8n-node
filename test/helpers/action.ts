/**
 * Harness for Konsulin Gateway node tests: a mock gateway (its in-memory
 * transport behind a fake `helpers.httpRequest`), our party's credential
 * (SELF), the caller party (CALLER) registered with its X25519 key, and a
 * typed fake of the n8n execute context. Parameters resolve as n8n
 * resolves them (defaults applied, hidden ones left out, expressions
 * evaluated per item); `sendResponse` calls are recorded; the clock and
 * the retry sleep are injected.
 */
import type { KeyObject } from 'node:crypto';

import { NodeOperationError } from 'n8n-workflow';
import type {
  IBinaryData,
  IExecuteResponsePromiseData,
  INode,
  INodeExecutionData,
  INodeParameters,
} from 'n8n-workflow';

import { sealReplyHandle } from '../../lib/envelope/reply-handle';
import type { ReplyContext } from '../../lib/envelope/reply-context';
import { KonsulinGateway } from '../../nodes/KonsulinGateway/KonsulinGateway.node';
import { runGatewayNode } from '../../nodes/KonsulinGateway/execute';
import type { GatewayContext } from '../../nodes/KonsulinGateway/execute';
import { createMockGateway } from '../mock-gateway/mock-gateway';
import type { MockGateway } from '../mock-gateway/mock-gateway';
import type { ResultTicketInput } from '../mock-gateway/minters';
import { createTestParty, registrationOf } from '../mock-gateway/test-party';
import type { TestParty } from '../mock-gateway/test-party';
import { credentialDataOf, uniqueOrigin } from './credential';
import { CALLER, NOW, SELF, SERVICE } from './gateway-tokens';
import { referenceOpen } from './jwe';
import { parameterReader } from './n8n-workflow';
import { mockHttpRequestHelpers } from './n8n-http';

/** The webhook id of the default reply handle. */
export const ACTION_WEBHOOK_ID = 'wh-action-delivery';

/** Reply context members to override; undefined removes one. */
export type ContextOverrides = {
  readonly [K in keyof ReplyContext]?: ReplyContext[K] | undefined;
};

/** What a harness can share with another one (the trigger harness, end to end). */
export interface SharedGateway {
  readonly mock: MockGateway;
  readonly party: TestParty;
  readonly credential: Record<string, unknown>;
}

function keyOf(key: KeyObject | undefined): KeyObject {
  if (key === undefined) throw new Error('the test party has no encryption key');
  return key;
}

/** The action test harness; see the module comment. */
export class ActionHarness {
  readonly clock = { now: NOW * 1000 };
  /** The clock the node and the mock read, in Unix milliseconds. */
  nowMs: () => number = () => this.clock.now;
  readonly mock: MockGateway;
  /** Our party: the credential's keys. */
  readonly party: TestParty;
  /** The invoking party, registered with one X25519 key. */
  readonly caller = createTestParty(CALLER);
  credential: Record<string, unknown>;
  parameters: INodeParameters = {};
  items: INodeExecutionData[] = [{ json: {} }];
  continueOnFail = false;
  readonly responses: IExecuteResponsePromiseData[] = [];
  readonly sleeps: number[] = [];
  readonly gatewayCalls;

  readonly node: INode = {
    id: 'node-2',
    name: 'Konsulin Gateway',
    type: '@konsulin/n8n-nodes-konsulin.konsulinGateway',
    typeVersion: 1,
    position: [0, 0],
    parameters: {},
  };

  constructor(shared?: SharedGateway) {
    if (shared === undefined) {
      const origin = uniqueOrigin();
      // An injected delay fault passes on the test clock, not in real time.
      const sleep = (ms: number): Promise<void> => {
        this.clock.now += ms;
        return Promise.resolve();
      };
      this.mock = createMockGateway({ origin, nowMs: () => this.nowMs(), sleep });
      this.party = createTestParty(SELF);
      this.credential = credentialDataOf(this.party, {}, origin);
    } else {
      ({ mock: this.mock, party: this.party, credential: this.credential } = shared);
    }
    this.mock.registerParty(registrationOf(this.party));
    this.mock.registerParty(registrationOf(this.caller));
    this.gatewayCalls = mockHttpRequestHelpers(this.mock);
  }

  /** The caller's X25519 public key, as its party JWKS publishes it. */
  get callerEncPublicKey(): KeyObject {
    return keyOf(this.caller.encPublicKey);
  }

  /** Our X25519 private key (seals and opens reply handles). */
  get encPrivateKey(): KeyObject {
    return keyOf(this.party.encPrivateKey);
  }

  /**
   * A reply handle sealed by our credential: sync, answered by the
   * workflow and due in 13 s, with overrides (undefined removes a member).
   */
  handle(context: ContextOverrides = {}): string {
    const base = { v: 1, to: CALLER, service: SERVICE, webhookId: ACTION_WEBHOOK_ID };
    const full: Record<string, unknown> = {
      ...base,
      mode: 'sync',
      respond: 'node',
      deadline: this.nowMs() + 13_000,
      ...context,
    };
    for (const name of Object.keys(full)) {
      if (full[name] === undefined) Reflect.deleteProperty(full, name);
    }
    return sealReplyHandle(full as unknown as ReplyContext, this.encPrivateKey, SELF);
  }

  /** An async reply handle carrying a result ticket the mock minted (exp in one hour). */
  asyncHandle(ticket: Partial<ResultTicketInput> = {}): string {
    const exp = Math.floor(this.nowMs() / 1000) + 3600;
    const input = { aud: SELF, sub: CALLER, webhookId: ACTION_WEBHOOK_ID, exp, ...ticket };
    return this.handle({
      mode: 'async',
      deadline: undefined,
      webhookId: input.webhookId,
      resultTicket: this.mock.mintResultTicket(input),
      resultTicketExp: input.exp,
    });
  }

  /** The fake execute context over the current parameters and items. */
  context(): GatewayContext {
    const read = parameterReader(new KonsulinGateway(), this.parameters, this.items);
    const binaryOf = (itemIndex: number, name: string): IBinaryData => {
      const binary = this.items[itemIndex]?.binary?.[name];
      if (binary === undefined) {
        throw new NodeOperationError(this.node, `No binary data property "${name}" exists`);
      }
      return binary;
    };
    return {
      getInputData: () => this.items,
      getNodeParameter: ((name: string, itemIndex: number, fallback?: unknown) =>
        read(name, itemIndex, fallback)) as GatewayContext['getNodeParameter'],
      getCredentials: <T extends object>(): Promise<T> => Promise.resolve(this.credential as T),
      getNode: () => this.node,
      continueOnFail: () => this.continueOnFail,
      sendResponse: (response) => {
        this.responses.push(response);
        return Promise.resolve();
      },
      helpers: {
        httpRequest: this.gatewayCalls.helpers.httpRequest,
        assertBinaryData: binaryOf,
        getBinaryDataBuffer: (itemIndex: number, name: string) =>
          Promise.resolve(Buffer.from(binaryOf(itemIndex, name).data, 'base64')),
      },
    };
  }

  /**
   * Runs the node on the current items with the injected clock and sleep.
   *
   * @param adjust - changes the context first (to hand the node values n8n would not)
   */
  async run(
    adjust: (context: GatewayContext) => GatewayContext = (c) => c,
  ): Promise<INodeExecutionData[]> {
    const sleep = (ms: number): Promise<void> => {
      this.sleeps.push(ms);
      return Promise.resolve();
    };
    const context = adjust(this.context());
    const [items] = await runGatewayNode(context, { now: () => this.nowMs(), sleep });
    if (items === undefined) throw new Error('the node returned no output');
    return items;
  }

  /** The wrapper of a JWE sealed to the caller, opened with the caller's private key alone. */
  openAtCaller(jwe: string): Record<string, unknown> {
    const opened = referenceOpen(jwe, keyOf(this.caller.encPrivateKey));
    return JSON.parse(opened.plaintext.toString('utf8')) as Record<string, unknown>;
  }

  /** The protected header of a JWE. */
  static headerOf(jwe: string): Record<string, unknown> {
    const [header = ''] = jwe.split('.');
    return JSON.parse(Buffer.from(header, 'base64url').toString('utf8')) as Record<string, unknown>;
  }
}

/** The JSON of the only output item (fails when there is none or several). */
export function onlyJson(items: INodeExecutionData[]): Record<string, unknown> {
  if (items.length !== 1 || items[0] === undefined) throw new Error('expected exactly one item');
  return items[0].json;
}
