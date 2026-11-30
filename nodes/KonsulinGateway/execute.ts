/**
 * Runs the Konsulin Gateway node: it reads the credential once, builds
 * the gateway transport over n8n's request helper (the credential's TLS
 * rules), then runs the chosen operation for each input item in order.
 * Every output item is paired with its input item.
 */
import { NodeOperationError, sleep } from 'n8n-workflow';
import type { IDataObject, IExecuteFunctions, INodeExecutionData } from 'n8n-workflow';

import type { Sleep } from '../../lib/gateway/retry-policy';
import type { Transport } from '../../lib/gateway/transport';
import { loadGatewayCredential } from '../shared/credential-config';
import type { GatewayCredential } from '../shared/credential-config';
import { httpRequestTransport } from '../shared/transport';
import { sealResult } from './operations/seal-result';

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

/** What an operation runs with, for one item. */
export interface OperationInput {
  readonly context: GatewayContext;
  readonly deps: GatewayNodeDeps;
  readonly credential: GatewayCredential;
  readonly transport: Transport;
  readonly itemIndex: number;
  readonly item: INodeExecutionData;
}

/** One operation: the output JSON for one item. */
export type Operation = (input: OperationInput) => Promise<IDataObject>;

const OPERATIONS: Readonly<Record<string, Operation>> = {
  sealResult,
};

const DEFAULT_DEPS: GatewayNodeDeps = { now: () => Date.now(), sleep };

/**
 * Runs the node on the items of `context`.
 *
 * @param deps - the clock and sleep; the wall clock and n8n's sleep by default
 */
export async function runGatewayNode(
  context: GatewayContext,
  deps: GatewayNodeDeps = DEFAULT_DEPS,
): Promise<INodeExecutionData[][]> {
  const items = context.getInputData();
  const credential = await loadGatewayCredential(context);
  const transport = httpRequestTransport(context.helpers, credential.pins);
  const output: INodeExecutionData[] = [];
  for (const [itemIndex, item] of items.entries()) {
    const operation = OPERATIONS[context.getNodeParameter('operation', itemIndex, '')];
    if (operation === undefined) {
      throw new NodeOperationError(context.getNode(), 'The operation is not supported');
    }
    const json = await operation({ context, deps, credential, transport, itemIndex, item });
    output.push({ json, pairedItem: { item: itemIndex } });
  }
  return [output];
}
