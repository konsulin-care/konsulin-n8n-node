/**
 * Runs the Konsulin Gateway node: it reads the credential once, builds
 * the gateway transport over n8n's request helper (the credential's TLS
 * rules), then runs the chosen operation for each input item in order.
 * Every output item is paired with its input item. A failure is raised
 * as a neutral n8n error (nodes/KonsulinGateway/errors.ts), or, with
 * `continueOnFail()`, output as an error item while the next items run.
 */
import { sleep } from 'n8n-workflow';
import type { IDataObject, IExecuteFunctions, INodeExecutionData } from 'n8n-workflow';

import type { Sleep } from '../../lib/gateway/retry-policy';
import type { Transport } from '../../lib/gateway/transport';
import { CREDENTIAL_NAME, parseGatewayCredential } from '../shared/credential-config';
import type { GatewayCredential } from '../shared/credential-config';
import { httpRequestTransport } from '../shared/transport';
import { ActionError, errorItemJson, toNodeError } from './errors';
import { createListingOperation } from './operations/create-listing';
import { getListingOperation } from './operations/get-listing';
import { listMyListingsOperation } from './operations/list-my-listings';
import { respond } from './operations/respond';
import { sealResult } from './operations/seal-result';
import { sendResult } from './operations/send-result';
import { signedRequestOperation } from './operations/signed-request';
import { updateListingOperation } from './operations/update-listing';

/** The parts of the n8n execute context the node uses. */
export type GatewayContext = Pick<
  IExecuteFunctions,
  | 'getInputData'
  | 'getNodeParameter'
  | 'getCredentials'
  | 'getNode'
  | 'continueOnFail'
  | 'sendResponse'
> & {
  readonly helpers: Pick<
    IExecuteFunctions['helpers'],
    'httpRequest' | 'assertBinaryData' | 'getBinaryDataBuffer'
  >;
};

/** The clock and the wait between gateway attempts (injected by tests). */
export interface GatewayNodeDeps {
  /** The clock, in Unix milliseconds. */
  readonly now: () => number;
  readonly sleep: Sleep;
}

/** The credential and the transport built from it, shared by every item of a run. */
interface Setup {
  readonly credential: GatewayCredential;
  readonly transport: Transport;
}

/** What an operation runs with, for one item. */
export interface OperationInput extends Setup {
  readonly context: GatewayContext;
  readonly deps: GatewayNodeDeps;
  readonly itemIndex: number;
  readonly item: INodeExecutionData;
  /** Webhook ids this run already answered over HTTP. */
  readonly answered: Set<string>;
}

/** One operation: one output JSON, or several for a list operation. */
export type Operation = (input: OperationInput) => Promise<IDataObject | IDataObject[]>;

/** The operations by parameter value (a Map: inherited names such as `constructor` are none). */
const OPERATIONS: ReadonlyMap<unknown, Operation> = new Map<unknown, Operation>([
  ['respond', respond],
  ['sealResult', sealResult],
  ['sendResult', sendResult],
  ['signedRequest', signedRequestOperation],
  ['createListing', createListingOperation],
  ['getListing', getListingOperation],
  ['listMyListings', listMyListingsOperation],
  ['updateListing', updateListingOperation],
]);

const DEFAULT_DEPS: GatewayNodeDeps = { now: () => Date.now(), sleep };

/** Reads and parses the credential (a refusal is a coded CredentialConfigError). */
async function setUp(context: GatewayContext): Promise<Setup> {
  const credential = parseGatewayCredential(await context.getCredentials(CREDENTIAL_NAME));
  return { credential, transport: httpRequestTransport(context.helpers, credential.pins) };
}

/** What every item of one run shares. */
interface RunState {
  readonly context: GatewayContext;
  readonly deps: GatewayNodeDeps;
  readonly setup: Promise<Setup>;
  readonly answered: Set<string>;
}

/** Runs the item's operation. */
async function runItem(
  run: RunState,
  itemIndex: number,
  item: INodeExecutionData,
): Promise<IDataObject | IDataObject[]> {
  const { context, deps, answered } = run;
  const shared = await run.setup;
  const operation = OPERATIONS.get(context.getNodeParameter('operation', itemIndex, ''));
  if (operation === undefined) throw new ActionError('action.operation');
  return await operation({ ...shared, context, deps, itemIndex, item, answered });
}

/**
 * Runs the node on the items of `context`.
 *
 * @param deps - the clock and sleep; the wall clock and n8n's sleep by default
 * @throws NodeOperationError or NodeApiError for the first failed item,
 *   unless `continueOnFail()` holds
 */
export async function runGatewayNode(
  context: GatewayContext,
  deps: GatewayNodeDeps = DEFAULT_DEPS,
): Promise<INodeExecutionData[][]> {
  const setup = setUp(context);
  // Settled per item below; this keeps an early rejection from going unhandled.
  setup.catch(() => undefined);
  const run: RunState = { context, deps, setup, answered: new Set() };
  const output: INodeExecutionData[] = [];
  for (const [itemIndex, item] of context.getInputData().entries()) {
    const outcome = await runItem(run, itemIndex, item).then(
      (json) => ({ ok: true as const, json }),
      (error: unknown) => ({ ok: false as const, error }),
    );
    if (outcome.ok) {
      const results = Array.isArray(outcome.json) ? outcome.json : [outcome.json];
      for (const json of results) {
        output.push({ json, pairedItem: { item: itemIndex } });
      }
      continue;
    }
    const error = toNodeError(context.getNode(), outcome.error, itemIndex);
    if (!context.continueOnFail()) throw error;
    output.push({ json: errorItemJson(error), pairedItem: { item: itemIndex } });
  }
  return [output];
}
