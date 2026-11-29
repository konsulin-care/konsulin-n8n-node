import { NodeConnectionTypes } from 'n8n-workflow';
import type {
  INodeType,
  INodeTypeDescription,
  IWebhookFunctions,
  IWebhookResponseData,
} from 'n8n-workflow';

import { konsulinGatewayApiTest } from '../shared/credential-test';
import { triggerProperties } from './description';
import { runTriggerWebhook } from './webhook';

/** Webhook lifecycle hook for an endpoint that exists only inside n8n. */
function nothingToRegister(): Promise<boolean> {
  return Promise.resolve(true);
}

/**
 * Konsulin Trigger: accepts gateway-routed async or sync invocations, or
 * gateway events, verifies and authorizes them locally, dedupes, decrypts
 * and emits one item. The webhook answers in `onReceived` mode for async
 * invocations answered immediately and for events; otherwise the
 * workflow answers through the Konsulin Gateway node (`responseNode`),
 * and a workflow that never answers gets the static 500.
 */
export class KonsulinTrigger implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'Konsulin Trigger',
    name: 'konsulinTrigger',
    icon: { light: 'file:konsulin.svg', dark: 'file:konsulin.dark.svg' },
    group: ['trigger'],
    version: 1,
    subtitle: '={{$parameter["accept"]}}',
    description: 'Receive verified deliveries and events from the Konsulin gateway',
    defaults: { name: 'Konsulin Trigger' },
    inputs: [],
    outputs: [NodeConnectionTypes.Main],
    credentials: [
      { name: 'konsulinGatewayApi', required: true, testedBy: 'konsulinGatewayApiTest' },
    ],
    webhooks: [
      {
        name: 'default',
        httpMethod: 'POST',
        path: 'konsulin',
        responseMode:
          '={{$parameter["accept"] === "event" || ($parameter["accept"] === "async" && $parameter["respond"] === "immediately") ? "onReceived" : "responseNode"}}',
        // Static fallback for a workflow that never answers: retryable, never a hidden 2xx.
        responseCode: '={{500}}',
        // Whatever happens, n8n itself never echoes item data to the caller.
        responseData: 'noData',
      },
    ],
    properties: triggerProperties,
  };

  methods = {
    credentialTest: { konsulinGatewayApiTest },
  };

  webhookMethods = {
    default: {
      checkExists: nothingToRegister,
      create: nothingToRegister,
      delete: nothingToRegister,
    },
  };

  /** Handles one gateway request (see nodes/KonsulinTrigger/webhook.ts). */
  async webhook(this: IWebhookFunctions): Promise<IWebhookResponseData> {
    return await runTriggerWebhook(this);
  }
}
