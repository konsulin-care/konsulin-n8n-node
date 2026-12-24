import { NodeOperationError } from 'n8n-workflow';
import type { IHttpRequestOptions, INodeParameters } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.items = [{ json: {} }];
});

function header(call: IHttpRequestOptions | undefined, name: string): string | undefined {
  return (call?.headers as Record<string, string> | undefined)?.[name];
}

/** Creates a listing through the node and returns its listing_id. */
async function create(name: string): Promise<string> {
  harness.parameters = {
    operation: 'createListing',
    listingName: name,
    endpointUrl: 'https://n8n.example.com/channel',
  };
  const items = await harness.run();
  const json = items[0]?.json;
  if (json === undefined) throw new Error('expected the create to output an item');
  const listingId = json['listing_id'];
  if (typeof listingId !== 'string') throw new Error('expected a listing_id string');
  return listingId;
}

/** Sets a listing state through a signed PATCH with a fresh key. */
async function setState(listingId: string, key: string, state: string): Promise<void> {
  harness.parameters = {
    operation: 'signedRequest',
    method: 'PATCH',
    path: `/v1/listings/${listingId}`,
    sendBody: true,
    jsonBody: JSON.stringify({ state }),
    idempotencyKey: key,
  };
  await harness.run();
}

const LIST: INodeParameters = { operation: 'listMyListings' };

describe('List My Listings', () => {
  it('sends a signed GET /v1/listings/mine and outputs one item per listing in every state', async () => {
    const retired = await create('Retired listing');
    await setState(retired, 'retire-listing-1', 'retired');
    const paused = await create('Paused listing');
    await setState(paused, 'pause-listing-2', 'paused');
    const active = await create('Active listing');
    harness.parameters = { ...LIST };
    harness.items = [{ json: {} }];
    harness.gatewayCalls.calls.length = 0;

    const output = await harness.run();
    expect(output.map((item) => item.json['listing_id'])).toEqual([retired, paused, active]);
    expect(output.map((item) => item.json['state'])).toEqual(['retired', 'paused', 'active']);
    expect(output.map((item) => item.pairedItem)).toEqual([{ item: 0 }, { item: 0 }, { item: 0 }]);
    const [call] = harness.gatewayCalls.calls;
    expect(call?.method).toBe('GET');
    expect(call?.url).toBe(`${harness.mock.origin}/v1/listings/mine`);
    expect(header(call, 'Authorization')).toMatch(/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    expect(header(call, 'Idempotency-Key')).toBeUndefined();
    expect(call?.body).toBeUndefined();
  });

  it('outputs no item for an empty list', async () => {
    harness.parameters = { ...LIST };
    const output = await harness.run();
    expect(output).toEqual([]);
    expect(harness.gatewayCalls.calls).toHaveLength(1);
    expect(new URL(String(harness.gatewayCalls.calls[0]?.url)).pathname).toBe('/v1/listings/mine');
  });

  it('sends a set Name filter as the encoded name query parameter', async () => {
    const id = await create('Alpha Listing & Co');
    await create('Other listing');
    harness.parameters = { ...LIST, listingFilterName: 'Alpha Listing & Co' };
    harness.gatewayCalls.calls.length = 0;

    const output = await harness.run();
    expect(output.map((item) => item.json['listing_id'])).toEqual([id]);
    const [call] = harness.gatewayCalls.calls;
    const url = new URL(String(call?.url));
    expect(url.pathname).toBe('/v1/listings/mine');
    expect(url.searchParams.get('name')).toBe('Alpha Listing & Co');
    expect(call?.url).toContain('%26');
  });

  it('omits the name query when the filter is empty', async () => {
    harness.parameters = { ...LIST, listingFilterName: '' };
    await harness.run();
    const url = new URL(String(harness.gatewayCalls.calls[0]?.url));
    expect(url.pathname).toBe('/v1/listings/mine');
    expect(url.search).toBe('');
  });

  it('pairs several listings with the input item that requested them', async () => {
    await create('First input');
    await create('Second input');
    harness.parameters = { ...LIST, listingFilterName: '={{ $json.name }}' };
    harness.items = [{ json: { name: 'First input' } }, { json: { name: 'Second input' } }];

    const output = await harness.run();
    expect(output.map((item) => item.json['name'])).toEqual(['First input', 'Second input']);
    expect(output.map((item) => item.pairedItem)).toEqual([{ item: 0 }, { item: 1 }]);
  });

  it.each([
    ['not JSON', 'ok'],
    ['no listings member', {}],
    ['listings is not an array', { listings: {} }],
    ['an array body', []],
    ['a non-object listing', { listings: ['bad'] }],
    ['a null listing', { listings: [null] }],
  ])('refuses a response with %s as listing.response', async (_label, body) => {
    harness.parameters = { ...LIST };
    harness.mock.inject({ path: '/v1/listings/mine' }, [{ status: 200, body }]);
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.description).toBe('Reason: listing.response');
  });
});
