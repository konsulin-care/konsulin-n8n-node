/**
 * The parameters of Create Listing. Defaults are the gateway's own;
 * operations/create-listing.ts validates every value before sending.
 */
import type { INodeProperties } from 'n8n-workflow';

const forCreateListing = { show: { operation: ['createListing'] } };

/** Parameters of Create Listing, in form order. */
export const listingProperties: INodeProperties[] = [
  {
    displayName: 'Name',
    name: 'listingName',
    type: 'string',
    required: true,
    default: '',
    description: "Unique among this party's active listings",
    displayOptions: forCreateListing,
  },
  {
    displayName: 'Description',
    name: 'listingDescription',
    type: 'string',
    typeOptions: { rows: 2 },
    default: '',
    description: 'Optional; empty sends none',
    displayOptions: forCreateListing,
  },
  {
    displayName: 'Endpoint URL',
    name: 'endpointUrl',
    type: 'string',
    required: true,
    default: '',
    placeholder: 'https://n8n.example.com/channel',
    description: 'Where buyers communicate with this provider after authorization (https)',
    displayOptions: forCreateListing,
  },
  {
    displayName: 'Price',
    name: 'price',
    type: 'number',
    required: true,
    typeOptions: { minValue: 0, numberPrecision: 0 },
    default: 0,
    description:
      'In minor units of the currency (whole number). 0 is a free listing: purchases complete without a payment provider.',
    displayOptions: forCreateListing,
  },
  {
    displayName: 'Invocation',
    name: 'invocation',
    type: 'options',
    options: [
      { name: 'Commodity', value: 'commodity', description: 'Direct channel only' },
      { name: 'Webhook', value: 'webhook', description: 'Invoked through the gateway webhooks' },
    ],
    default: 'commodity',
    displayOptions: forCreateListing,
  },
  {
    displayName: 'Mode',
    name: 'mode',
    type: 'options',
    options: [
      { name: 'Sync', value: 'sync', description: 'The workflow answers within the sync deadline' },
      { name: 'Async', value: 'async', description: 'The workflow answers later with Send Result' },
    ],
    required: true,
    default: '',
    displayOptions: { show: { operation: ['createListing'], invocation: ['webhook'] } },
  },
  {
    displayName: 'Billing',
    name: 'billing',
    type: 'options',
    options: [
      { name: 'One-Time', value: 'one_time', description: 'A single purchase' },
      { name: 'Per Use', value: 'per_use', description: 'Each use is paid separately' },
      {
        name: 'Subscription',
        value: 'subscription',
        description: 'Recurring access billed per period',
      },
    ],
    default: 'one_time',
    displayOptions: forCreateListing,
  },
  {
    displayName: 'Period',
    name: 'period',
    type: 'options',
    options: [
      { name: 'Month', value: 'month' },
      { name: 'Quarter', value: 'quarter' },
      { name: 'Year', value: 'year' },
    ],
    required: true,
    default: '',
    displayOptions: { show: { operation: ['createListing'], billing: ['subscription'] } },
  },
  {
    displayName: 'Quota',
    name: 'quota',
    type: 'number',
    typeOptions: { minValue: 0, numberPrecision: 0 },
    default: 0,
    description:
      'Optional positive whole number of uses; 0 leaves it unset. Only with gateway metering.',
    displayOptions: { show: { operation: ['createListing'], billing: ['subscription'] } },
  },
  {
    displayName: 'Price Scope',
    name: 'priceScope',
    type: 'options',
    options: [
      { name: 'Party', value: 'party', description: 'One price for the buying party' },
      {
        name: 'User',
        value: 'user',
        description: 'Priced per user: payments must name a customer reference',
      },
    ],
    default: 'party',
    displayOptions: forCreateListing,
  },
  {
    displayName: 'Metering',
    name: 'metering',
    type: 'options',
    options: [
      {
        name: 'Gateway',
        value: 'gateway',
        description: 'The gateway keeps entitlement: a paid purchase grants lifetime access',
      },
      {
        name: 'Provider',
        value: 'provider',
        description: "Quota and expiry are left to the provider's endpoint",
      },
    ],
    default: 'gateway',
    displayOptions: forCreateListing,
  },
  {
    displayName: 'Idempotency Key',
    name: 'listingIdempotencyKey',
    type: 'string',
    default: '',
    description:
      'Sent on every attempt of this listing request; empty for a fresh key per item. 8 to 128 of A-Z a-z 0-9 . _ : -.',
    displayOptions: forCreateListing,
  },
];
