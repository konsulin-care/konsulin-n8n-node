/**
 * Workflow-level harness: runs an example workflow (examples/*.json) the
 * way n8n runs it for one HTTP request. The Konsulin Trigger's own
 * `webhook()` answers or defers; then each node of the chain runs on the
 * previous node's output, with parameters evaluated by n8n-workflow's
 * expression engine over the run data (see run-data.ts). The Konsulin
 * Gateway node's own `execute()` runs, answering through the trigger's
 * response like n8n's
 * `sendResponse` (first answer wins); Set and No Operation are emulated
 * (core-nodes.ts). A deferred request nobody answered gets n8n's answer:
 * the static 500, or 500 "Error in workflow" when a node failed.
 *
 * The mock gateway, our party (the credential) and the caller party are
 * per instance; keys are generated at run time.
 */
import type {
  IExecuteFunctions,
  INode,
  INodeExecutionData,
  IWebhookFunctions,
  IWorkflowSettings,
} from 'n8n-workflow';

import { KonsulinGateway } from '../../nodes/KonsulinGateway/KonsulinGateway.node';
import type { GatewayContext } from '../../nodes/KonsulinGateway/execute';
import { KonsulinTrigger } from '../../nodes/KonsulinTrigger/KonsulinTrigger.node';
import type { MockGateway } from '../mock-gateway/mock-gateway';
import type { DeliveryInput, EventInput } from '../mock-gateway/minters';
import { createTestParty, registrationOf } from '../mock-gateway/test-party';
import { CALLER, SELF, SERVICE } from '../helpers/gateway-tokens';
import { referenceOpen } from '../helpers/jwe';
import { mockHttpRequestHelpers } from '../helpers/n8n-http';
import { evaluateWebhookField } from '../helpers/n8n-workflow';
import { TriggerHarness } from '../helpers/trigger';
import { FakeResponse } from '../helpers/trigger';
import type { FakeRequest } from '../helpers/trigger';
import { runNoOp, runSet } from './core-nodes';
import { answerAsN8n, respondAsN8n, snapshot } from './n8n-response';
import type { WorkflowRun } from './n8n-response';
import { WorkflowRunData } from './run-data';
import { NODE_TYPES, PLACEHOLDER_CREDENTIAL_ID, loadExample, successorOf } from './workflow-file';
import type { WorkflowFile } from './workflow-file';

export type { WorkflowRun } from './n8n-response';

/** An invocation request to build (async with a result ticket by default). */
export interface InvocationOptions {
  readonly webhookId: string;
  readonly mode?: 'async' | 'sync';
  /** Async only: whether the body carries a result ticket (default true). */
  readonly ticket?: boolean;
  readonly token?: Partial<DeliveryInput>;
}

/** A sealed result opened at the caller: the wrapper binding and the decoded data. */
export interface OpenedResult {
  readonly from: unknown;
  readonly to: unknown;
  readonly service: unknown;
  readonly data: unknown;
}

const NODE_CLASSES = {
  [NODE_TYPES.trigger]: new KonsulinTrigger(),
  [NODE_TYPES.gateway]: new KonsulinGateway(),
};

/** The example harness; see the module comment. */
export class ExampleWorkflow {
  readonly trigger = new TriggerHarness();
  readonly caller = createTestParty(CALLER);
  /** The workflow settings the trigger sees (the example's, unless a test changes them). */
  settings: IWorkflowSettings;
  readonly #file: WorkflowFile;
  readonly #hooks = new Map<string, () => void>();
  readonly #http;

  /** @param fileName - the example under examples/ */
  constructor(fileName: string) {
    this.#file = loadExample(fileName);
    this.settings = { ...this.#file.settings };
    this.mock.registerParty(registrationOf(this.trigger.party));
    this.mock.registerParty(registrationOf(this.caller));
    this.#http = mockHttpRequestHelpers(this.mock);
  }

  /** The mock gateway behind both nodes. */
  get mock(): MockGateway {
    return this.trigger.mock;
  }

  /** Runs `hook` right before node `name` on later requests; undefined removes it. */
  beforeNode(name: string, hook: (() => void) | undefined): void {
    if (hook === undefined) this.#hooks.delete(name);
    else this.#hooks.set(name, hook);
  }

  /** A signed invocation from CALLER carrying `{"question":"ping"}`. */
  invocation(options: InvocationOptions): FakeRequest {
    const { webhookId, mode = 'async' } = options;
    const data = Buffer.from('{"question":"ping"}').toString('base64');
    const envelope = this.trigger.envelope({ data });
    const ticket = mode === 'async' && options.ticket !== false;
    const body =
      mode === 'sync'
        ? envelope
        : ticket
          ? { envelope, result_ticket: this.#ticket(webhookId) }
          : { envelope };
    const rawBody = Buffer.from(JSON.stringify(body), 'utf8');
    const token = this.mock.mintDelivery({
      aud: SELF,
      sub: CALLER,
      webhookId,
      service: SERVICE,
      body: rawBody,
      ...options.token,
    });
    const headers = {
      'content-type': 'application/json',
      authorization: `Bearer ${token}`,
      'webhook-id': webhookId,
    };
    return { method: 'POST', headers, rawBody };
  }

  /** A signed gateway event (purpose service-result by default). */
  event(overrides: Partial<EventInput> & { webhookId: string }): FakeRequest {
    return this.trigger.event(overrides);
  }

  /** The same request with one space added to its body, under the same token. */
  static tampered(request: FakeRequest): FakeRequest {
    const text = (request.rawBody ?? Buffer.alloc(0)).toString('utf8');
    return { ...request, rawBody: Buffer.from(text.replace('{', '{ '), 'utf8') };
  }

  /** Sends `request` to the workflow and runs whatever the trigger starts. */
  async send(request: FakeRequest): Promise<WorkflowRun> {
    const triggerNode = this.#triggerNode();
    this.trigger.parameters = structuredClone(triggerNode.parameters);
    this.trigger.settings = this.settings;
    // The node's own webhook(), on the harness's typed fake of the webhook context.
    const response = new FakeResponse();
    const context = this.trigger.context(request, response) as unknown as IWebhookFunctions;
    const result = await NODE_CLASSES[NODE_TYPES.trigger].webhook.call(context);
    // The trigger's own answer reaches the client before the workflow runs.
    if (response.headersSent) response.deliver();
    const items = result.workflowData?.[0];
    const outputs = new Map<string, INodeExecutionData[]>();
    if (items === undefined) return snapshot(response, false, undefined, outputs);
    const error = await this.#execute(triggerNode.name, items, response, outputs).then(
      () => undefined,
      (failure: unknown) => failure,
    );
    if (!response.headersSent) answerAsN8n(response, error);
    return snapshot(response, true, error, outputs);
  }

  /** The results the mock gateway accepted for `webhookId` (compact JWEs). */
  resultsFor(webhookId: string): string[] {
    return this.mock.results
      .filter((record) => record.webhookId === webhookId)
      .map((record) => record.result);
  }

  /** Opens a sealed result with the caller's private key alone. */
  openAtCaller(jwe: string): OpenedResult {
    const key = this.caller.encPrivateKey;
    if (key === undefined) throw new Error('the caller has no encryption key');
    const wrapper = JSON.parse(referenceOpen(jwe, key).plaintext.toString('utf8')) as Record<
      string,
      unknown
    >;
    const data = Buffer.from(String(wrapper['data']), 'base64').toString('utf8');
    const { from, to, service } = wrapper;
    return { from, to, service, data: JSON.parse(data) as unknown };
  }

  /** The responseMode n8n computes for the trigger with the example's parameters. */
  responseMode(): unknown {
    const triggerNode = this.#triggerNode();
    return evaluateWebhookField(new KonsulinTrigger(), triggerNode.parameters, 'responseMode');
  }

  #triggerNode(): INode {
    const [node] = this.#file.nodes;
    if (node?.type !== NODE_TYPES.trigger)
      throw new Error('the example must start with the trigger');
    return node;
  }

  #ticket(webhookId: string): string {
    return this.mock.mintResultTicket({ aud: SELF, sub: CALLER, webhookId });
  }

  async #execute(
    triggerName: string,
    items: INodeExecutionData[],
    response: FakeResponse,
    outputs: Map<string, INodeExecutionData[]>,
  ): Promise<void> {
    const run = new WorkflowRunData({ ...this.#file, settings: this.settings }, NODE_CLASSES);
    run.record(triggerName, items);
    outputs.set(triggerName, items);
    let parent = triggerName;
    let input = items;
    for (let name = successorOf(this.#file, parent); name !== undefined;) {
      this.#hooks.get(name)?.();
      const node = run.node(name);
      const output = await this.#runNode(node, input, parent, run, response);
      run.record(name, output, parent);
      outputs.set(name, output);
      [parent, input] = [name, output];
      name = successorOf(this.#file, name);
    }
  }

  async #runNode(
    node: INode,
    input: INodeExecutionData[],
    parent: string,
    run: WorkflowRunData,
    response: FakeResponse,
  ): Promise<INodeExecutionData[]> {
    if (node.type === NODE_TYPES.noOp) return runNoOp(input);
    if (node.type === NODE_TYPES.set) {
      return runSet(node, input, (value, index) => run.evaluate(value, node, input, parent, index));
    }
    if (node.type !== NODE_TYPES.gateway) throw new Error(`unsupported node type ${node.type}`);
    if (node.credentials?.['konsulinGatewayApi']?.id !== PLACEHOLDER_CREDENTIAL_ID) {
      throw new Error(`${node.name}: unexpected credential reference`);
    }
    const read = run.reader(node, input, parent);
    const context: GatewayContext = {
      getInputData: () => input,
      getNodeParameter: ((name: string, itemIndex: number, fallback?: unknown) =>
        read(name, itemIndex, fallback)) as GatewayContext['getNodeParameter'],
      getCredentials: <T extends object>(): Promise<T> =>
        Promise.resolve(this.trigger.credential as T),
      getNode: () => node,
      continueOnFail: () => false,
      sendResponse: (answer) => {
        respondAsN8n(response, answer);
        return Promise.resolve();
      },
      helpers: {
        httpRequest: this.#http.helpers.httpRequest,
        assertBinaryData: () => {
          throw new Error('the examples carry no binary data');
        },
        getBinaryDataBuffer: () => Promise.reject(new Error('the examples carry no binary data')),
      },
    };
    // The node's own execute(): the wall clock (faked by the tests) and n8n's sleep.
    const gatewayNode = NODE_CLASSES[NODE_TYPES.gateway];
    const [items = []] = await gatewayNode.execute.call(context as unknown as IExecuteFunctions);
    return items;
  }
}
