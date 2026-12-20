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
 * Konsulin Trigger: accepts gateway-routed invocations (async or sync by
 * the signed mode claim) or gateway events, verifies and authorizes them
 * locally, dedupes, decrypts and emits one item. Invocations always use
 * n8n's `responseNode` mode: a sync invocation is answered by the workflow
 * through the Konsulin Gateway node, and so is a deferred async one; an
 * async invocation with Respond Immediately is answered 200 by the trigger
 * itself, and a workflow that never answers a deferred delivery gets the
 * static 500. Gateway events use `onReceived` and are answered 202 once
 * verified.
 */
export class KonsulinTrigger implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'Konsulin Trigger',
    name: 'konsulinTrigger',
    icon: { light: 'file:konsulin.svg', dark: 'file:konsulin.dark.svg' },
    group: ['trigger'],
    version: 1,
    subtitle: '={{$parameter["kind"]}}',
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
        responseMode: '={{$parameter["kind"] === "event" ? "onReceived" : "responseNode"}}',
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
