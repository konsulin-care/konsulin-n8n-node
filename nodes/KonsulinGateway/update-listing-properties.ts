/**
 * Parameters of Update Listing: the mutable fields to change and an
 * optional Idempotency Key. Only the fields present in the collection are
 * sent; operations/update-listing.ts validates every value before sending.
 */
import type { INodeProperties } from 'n8n-workflow';

const forUpdateListing = { show: { operation: ['updateListing'] } };

/** Parameters of Update Listing, in form order. */
export const updateListingProperties: INodeProperties[] = [
  {
    displayName: 'Update Fields',
    name: 'updateFields',
    type: 'collection',
    placeholder: 'Add Field',
    default: {},
    description: 'Only the fields added here are sent; set at least one',
    displayOptions: forUpdateListing,
    options: [
      {
        displayName: 'Description',
        name: 'description',
        type: 'string',
        typeOptions: { rows: 2 },
        default: '',
        description: 'The new description; an empty text clears it',
      },
      {
        displayName: 'Endpoint URL',
        name: 'endpointUrl',
        type: 'string',
        default: '',
        placeholder: 'https://n8n.example.com/channel',
        description: 'The new absolute https endpoint URL',
      },
      {
        displayName: 'Mode',
        name: 'mode',
        type: 'options',
        options: [
          {
            name: 'Sync',
            value: 'sync',
            description: 'The workflow answers within the sync deadline',
          },
          {
            name: 'Async',
            value: 'async',
            description: 'The workflow answers later with Send Result',
          },
        ],
        default: '',
        description: 'Webhook listings only, and only while the listing is paused',
      },
      {
        displayName: 'Price',
        name: 'price',
        type: 'number',
        typeOptions: { minValue: 0, numberPrecision: 0 },
        default: 0,
        description: 'The new price in minor units (whole number)',
      },
      {
        displayName: 'Quota',
        name: 'quota',
        type: 'number',
        typeOptions: { minValue: 0, numberPrecision: 0 },
        default: 0,
        description: 'The new positive whole number of uses; subscription listings only',
      },
      {
        displayName: 'State',
        name: 'state',
        type: 'options',
        options: [
          { name: 'Active', value: 'active', description: 'Accepting invocations' },
          { name: 'Paused', value: 'paused', description: 'Temporarily not accepting invocations' },
          {
            name: 'Retired',
            value: 'retired',
            description: 'Final; the listing cannot be revived',
          },
        ],
        default: '',
        description: 'The new lifecycle state; retired is final',
      },
    ],
  },
  {
    displayName: 'Idempotency Key',
    name: 'updateIdempotencyKey',
    type: 'string',
    default: '',
    description:
      'Sent on every attempt of this update; empty for a fresh key per item. 8 to 128 of A-Z a-z 0-9 . _ : -.',
    displayOptions: forUpdateListing,
  },
];
