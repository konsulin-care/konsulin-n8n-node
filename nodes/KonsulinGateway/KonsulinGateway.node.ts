import { NodeConnectionTypes } from 'n8n-workflow';
import type {
  IExecuteFunctions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
} from 'n8n-workflow';

import { konsulinGatewayApiTest } from '../shared/credential-test';
import { gatewayProperties } from './description';
import { runGatewayNode } from './execute';

/**
 * Konsulin Gateway: the provider's outbound side. It answers invocations
 * the Konsulin Trigger accepted, through their opaque reply handle (Seal
 * Result, Send Result, Respond), and sends party-signed requests to the
 * gateway of the credential (Signed Request, Create Listing).
 */
export class KonsulinGateway implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'Konsulin Gateway',
    name: 'konsulinGateway',
    icon: {
      light: 'file:../KonsulinTrigger/konsulin.svg',
      dark: 'file:../KonsulinTrigger/konsulin.dark.svg',
    },
    group: ['transform'],
    version: 1,
    subtitle: '={{$parameter["operation"]}}',
    description: 'Send sealed results and signed requests through the Konsulin gateway',
    defaults: { name: 'Konsulin Gateway' },
    inputs: [NodeConnectionTypes.Main],
    outputs: [NodeConnectionTypes.Main],
    usableAsTool: true,
    credentials: [
      { name: 'konsulinGatewayApi', required: true, testedBy: 'konsulinGatewayApiTest' },
    ],
    properties: gatewayProperties,
  };

  methods = {
    credentialTest: { konsulinGatewayApiTest },
  };

  /** Runs the chosen operation on every input item (see nodes/KonsulinGateway/execute.ts). */
  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    return await runGatewayNode(this);
  }
}
