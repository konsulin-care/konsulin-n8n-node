/**
 * The parameters of the Konsulin Gateway node, per operation. Values are
 * read and validated by the operations (nodes/KonsulinGateway/operations);
 * a parameter hidden for the chosen operation is never read.
 */
import type { INodeProperties } from 'n8n-workflow';

import { listingProperties } from './listing-properties';
import { listingSelectProperties } from './listing-select-properties';
import { updateListingProperties } from './update-listing-properties';

/** The operations that answer one verified invocation through its reply handle. */
const REPLY_OPERATIONS = ['respond', 'sealResult', 'sendResult'];
const RESULT_OPERATIONS = ['sealResult', 'sendResult'];
const WRITE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

const forResult = (dataSource: string) => ({
  show: { operation: RESULT_OPERATIONS, dataSource: [dataSource] },
});

const forSignedRequest = { show: { operation: ['signedRequest'] } };
const forWrites = { show: { operation: ['signedRequest'], method: WRITE_METHODS } };

/** The operation selector. */
const operation: INodeProperties = {
  displayName: 'Operation',
  name: 'operation',
  type: 'options',
  noDataExpression: true,
  options: [
    {
      name: 'Respond',
      value: 'respond',
      action: 'Answer an async invocation with a status',
      description: 'Answer an async invocation with a status and no body',
    },
    {
      name: 'Seal Result',
      value: 'sealResult',
      action: 'Seal a result for the caller',
      description: "Encrypt a result to the caller's key and output the sealed envelope",
    },
    {
      name: 'Send Result',
      value: 'sendResult',
      action: 'Send a sealed result to the caller',
      description: 'Seal a result and answer a sync invocation, or post an async result',
    },
    {
      name: 'Signed Request',
      value: 'signedRequest',
      action: 'Send a signed gateway request',
      description: 'Call a gateway API path as this party',
    },
    {
      name: 'Create Listing',
      value: 'createListing',
      action: 'Create a gateway listing',
      description: 'Create a listing for this party; listings cannot be deleted',
    },
    {
      name: 'Get Listing',
      value: 'getListing',
      action: 'Get a gateway listing',
      description: 'Get the owner row of a listing by ID or by exact name',
    },
    {
      name: 'List My Listings',
      value: 'listMyListings',
      action: 'List my listings',
      description: 'List the listings owned by this party in every state',
    },
    {
      name: 'Update Listing',
      value: 'updateListing',
      action: 'Update a gateway listing',
      description: 'Change the mutable fields or state of a listing owned by this party',
    },
  ],
  default: 'sendResult',
};

/** Parameters of the reply operations: the handle and where the result comes from. */
const replyProperties: INodeProperties[] = [
  {
    displayName: 'Reply Handle',
    name: 'replyHandle',
    type: 'string',
    required: true,
    default: '={{ $json.konsulin.reply }}',
    description:
      'The opaque reply handle the Konsulin Trigger emitted with the invocation (konsulin.reply)',
    displayOptions: { show: { operation: REPLY_OPERATIONS } },
  },
  {
    displayName: 'Result Source',
    name: 'dataSource',
    type: 'options',
    options: [
      {
        name: 'JSON Field',
        value: 'jsonField',
        description: 'The value of an item field, as JSON',
      },
      { name: 'Text', value: 'text', description: 'Text, as UTF-8' },
      { name: 'Binary Property', value: 'binary', description: 'The bytes of a binary property' },
    ],
    default: 'jsonField',
    displayOptions: { show: { operation: RESULT_OPERATIONS } },
  },
  {
    displayName: 'JSON Field',
    name: 'jsonField',
    type: 'string',
    required: true,
    default: 'result',
    description: 'The item field holding the result; use dots for nested fields',
    displayOptions: forResult('jsonField'),
  },
  {
    displayName: 'Text',
    name: 'text',
    type: 'string',
    typeOptions: { rows: 4 },
    default: '',
    description: 'The result text',
    displayOptions: forResult('text'),
  },
  {
    displayName: 'Binary Property',
    name: 'binaryProperty',
    type: 'string',
    default: 'data',
    description: 'The binary property holding the result bytes',
    displayOptions: forResult('binary'),
  },
  {
    displayName: 'Quota Remaining',
    name: 'quotaRemaining',
    type: 'string',
    default: '',
    description: 'Sync results only: sent as the X-Quota-Remaining header; digits only, or empty',
    displayOptions: { show: { operation: ['sendResult'] } },
  },
  {
    displayName: 'Status',
    name: 'status',
    type: 'options',
    options: [
      { name: 'Acknowledge (200)', value: 200 },
      { name: 'Payment Required (402)', value: 402 },
      { name: 'Busy (429)', value: 429 },
      { name: 'Unavailable (503)', value: 503 },
    ],
    default: 200,
    description: 'The status to answer the async invocation with; the body is empty',
    displayOptions: { show: { operation: ['respond'] } },
  },
];

/** Parameters of Signed Request. */
const requestProperties: INodeProperties[] = [
  {
    displayName: 'Method',
    name: 'method',
    type: 'options',
    options: ['GET', ...WRITE_METHODS].map((method) => ({ name: method, value: method })),
    default: 'GET',
    displayOptions: forSignedRequest,
  },
  {
    displayName: 'Path',
    name: 'path',
    type: 'string',
    required: true,
    default: '',
    placeholder: '/v1/',
    description: 'A plain path under /v1/ on the gateway of the credential, without a query',
    displayOptions: forSignedRequest,
  },
  {
    displayName: 'Query Parameters',
    name: 'queryParameters',
    type: 'fixedCollection',
    typeOptions: { multipleValues: true },
    placeholder: 'Add Parameter',
    default: {},
    options: [
      {
        name: 'parameter',
        displayName: 'Parameter',
        values: [
          { displayName: 'Name', name: 'name', type: 'string', default: '' },
          { displayName: 'Value', name: 'value', type: 'string', default: '' },
        ],
      },
    ],
    displayOptions: forSignedRequest,
  },
  {
    displayName: 'Send Body',
    name: 'sendBody',
    type: 'boolean',
    default: false,
    description: 'Whether to send a JSON body',
    displayOptions: forWrites,
  },
  {
    displayName: 'JSON Body',
    name: 'jsonBody',
    type: 'json',
    required: true,
    default: '{}',
    displayOptions: { show: { ...forWrites.show, sendBody: [true] } },
  },
  {
    displayName: 'Idempotency Key',
    name: 'idempotencyKey',
    type: 'string',
    default: '',
    description:
      'Sent on every attempt of this request; empty for a fresh key. 8 to 128 of A-Z a-z 0-9 . _ : -.',
    displayOptions: forWrites,
  },
];

/** The node's parameters, in form order. */
export const gatewayProperties: INodeProperties[] = [
  operation,
  ...replyProperties,
  ...requestProperties,
  ...listingProperties,
  ...listingSelectProperties,
  ...updateListingProperties,
];
