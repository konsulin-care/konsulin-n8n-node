/**
 * The parameters of the Konsulin Trigger. Their values are read by
 * trigger-config.ts and validated by lib/inbound before any request
 * content is looked at; an invalid setting answers 500.
 */
import type { INodeProperties } from 'n8n-workflow';

import { EVENT_PURPOSES } from '../../lib/tokens/kinds';

/** Shown for every mode except gateway events. */
const INVOCATIONS_ONLY = { hide: { accept: ['event'] } };

/** The four gateway event purposes (lib/tokens EVENT_PURPOSES), named for the form. */
const PURPOSE_OPTIONS = [
  { name: 'Payment Required', value: 'payment-required' },
  { name: 'Service Receipt', value: 'service-receipt' },
  { name: 'Service Result', value: 'service-result' },
  { name: 'Settlement Notification', value: 'settlement-notification' },
];

/** The trigger's parameters, in form order. */
export const triggerProperties: INodeProperties[] = [
  {
    displayName:
      'The gateway asserts who the sender is: a valid signature is not an authorization. Allow only the senders you serve and check each request in the workflow.',
    name: 'senderNotice',
    type: 'notice',
    default: '',
  },
  {
    displayName:
      "Every request is refused (500) unless this workflow's settings save no successful, failed or manual executions, so decrypted data is never stored.",
    name: 'executionsNotice',
    type: 'notice',
    default: '',
  },
  {
    displayName: 'Accept',
    name: 'accept',
    type: 'options',
    options: [
      {
        name: 'Async Invocation',
        value: 'async',
        description: 'A sealed envelope; the result is sent back through the gateway later',
      },
      {
        name: 'Sync Invocation',
        value: 'sync',
        description: 'A sealed envelope answered in the HTTP response',
      },
      {
        name: 'Async or Sync Invocation',
        value: 'both',
        description: 'Either shape; the workflow always answers',
      },
      {
        name: 'Gateway Event',
        value: 'event',
        description: 'A signed gateway notification, passed through once verified',
      },
    ],
    default: 'async',
  },
  {
    displayName:
      'Sync invocations must be answered by the Konsulin Gateway node (Send Result) within 13 seconds of arrival. Silence or an error answers 500.',
    name: 'syncNotice',
    type: 'notice',
    default: '',
    displayOptions: { show: { accept: ['sync', 'both'] } },
  },
  {
    displayName: 'Service',
    name: 'service',
    type: 'string',
    required: true,
    default: '',
    placeholder: 'svc-test',
    description: 'The only service this trigger accepts invocations for',
    displayOptions: INVOCATIONS_ONLY,
  },
  {
    displayName: 'Sender Policy',
    name: 'senderPolicy',
    type: 'options',
    options: [
      { name: 'Allowlist', value: 'allowlist', description: 'Only the listed parties' },
      { name: 'Any Sender', value: 'any', description: 'Every party the gateway routes here' },
    ],
    default: 'allowlist',
    displayOptions: INVOCATIONS_ONLY,
  },
  {
    displayName: 'Allowed Senders',
    name: 'senders',
    type: 'string',
    required: true,
    default: '',
    placeholder: 'pty-test-caller',
    description: 'Party IDs allowed to invoke, separated by commas or line breaks',
    displayOptions: { show: { senderPolicy: ['allowlist'] }, hide: { accept: ['event'] } },
  },
  {
    displayName: 'Max Requests per Sender per Minute',
    name: 'maxPerSenderPerMinute',
    type: 'number',
    typeOptions: { minValue: 0 },
    default: 60,
    description: 'Over the limit a sender gets 429 and the gateway retries later; 0 disables it',
    displayOptions: INVOCATIONS_ONLY,
  },
  {
    displayName: 'Respond',
    name: 'respond',
    type: 'options',
    options: [
      {
        name: 'Immediately',
        value: 'immediately',
        description: 'Answer 200 once the delivery verifies; the workflow runs after the answer',
      },
      {
        name: 'From the Konsulin Gateway Node',
        value: 'node',
        description: 'The workflow answers with Respond; if it never does, the answer is 500',
      },
    ],
    default: 'immediately',
    displayOptions: { show: { accept: ['async'] } },
  },
  {
    displayName: 'Max Envelope Age (Seconds)',
    name: 'maxAgeSeconds',
    type: 'number',
    typeOptions: { minValue: 1, maxValue: 900 },
    default: 300,
    description: 'How old a sealed envelope may be when it arrives',
    displayOptions: INVOCATIONS_ONLY,
  },
  {
    displayName: 'Data Format',
    name: 'dataFormat',
    type: 'options',
    options: [
      { name: 'JSON', value: 'json', description: 'Parse the data as JSON' },
      { name: 'Text', value: 'text', description: 'Decode the data as UTF-8 text' },
      {
        name: 'Binary',
        value: 'binary',
        description: 'Attach the data as the binary property "data"',
      },
    ],
    default: 'json',
    displayOptions: INVOCATIONS_ONLY,
  },
  {
    displayName: 'Event Purposes',
    name: 'eventPurposes',
    type: 'multiOptions',
    options: PURPOSE_OPTIONS,
    default: [...EVENT_PURPOSES],
    description: 'The gateway events this trigger accepts; any other purpose gets 403',
    displayOptions: { show: { accept: ['event'] } },
  },
];
