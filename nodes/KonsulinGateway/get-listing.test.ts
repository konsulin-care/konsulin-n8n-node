import { NodeApiError, NodeOperationError } from 'n8n-workflow';
import type { IHttpRequestOptions, INodeParameters } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness, onlyJson } from '../../test/helpers/action';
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
  return String(onlyJson(await harness.run())['listing_id']);
}

/** Retires a listing through a signed PATCH with a fresh key. */
async function retire(listingId: string, key: string): Promise<void> {
  harness.parameters = {
    operation: 'signedRequest',
    method: 'PATCH',
    path: `/v1/listings/${listingId}`,
    sendBody: true,
    jsonBody: '{"state":"retired"}',
    idempotencyKey: key,
  };
  await harness.run();
}

const BY_ID: INodeParameters = {
  operation: 'getListing',
  listingSelector: 'id',
  listingId: 'lst-test-1',
};

describe('Get Listing by ID', () => {
  it('sends a signed GET without an Idempotency-Key and outputs the owner row', async () => {
    const id = await create('Test listing');
    harness.parameters = { ...BY_ID, listingId: id };
    harness.gatewayCalls.calls.length = 0;
    const json = onlyJson(await harness.run());
    expect(json).toMatchObject({
      listing_id: id,
      name: 'Test listing',
      state: 'active',
      pending_deliveries: 0,
    });
    const [call] = harness.gatewayCalls.calls;
    expect(call?.method).toBe('GET');
    expect(call?.url).toBe(`${harness.mock.origin}/v1/listings/${id}`);
    expect(header(call, 'Authorization')).toMatch(/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    expect(header(call, 'Idempotency-Key')).toBeUndefined();
    expect(call?.body).toBeUndefined();
  });

  it('reports a 404 as a listing NodeApiError with status and gateway code', async () => {
    harness.parameters = { ...BY_ID, listingId: 'lst-missing' };
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('No listing with this ID belongs to this party');
    expect(error.httpCode).toBe('404');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-PAY-005');
    expect(harness.gatewayCalls.calls).toHaveLength(1);
  });

  it.each(['', '..', '../x', 'a/b', 'a?b=c', 'a b', 'a'.repeat(129)])(
    'refuses the unsafe listing ID %j before sending',
    async (listingId) => {
      harness.parameters = { ...BY_ID, listingId };
      const error = await rejectionOf(harness.run(), NodeOperationError);
      expect(error.message).toBe('Listing ID must be 1 to 128 characters of A-Z a-z 0-9 . _ : -');
      expect(error.description).toBe('Reason: listing.id');
      expect(harness.gatewayCalls.calls).toEqual([]);
    },
  );

  it('refuses a listing ID that is not text before sending', async () => {
    harness.parameters = { ...BY_ID, listingId: '={{ 5 }}' };
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.description).toBe('Reason: listing.id');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });
});

describe('Get Listing by name', () => {
  const BY_NAME: INodeParameters = {
    operation: 'getListing',
    listingSelector: 'name',
  };

  it('resolves the non-retired match through GET /v1/listings/mine?name=', async () => {
    const id = await create('Alpha Listing & Co');
    harness.parameters = { ...BY_NAME, listingLookupName: 'Alpha Listing & Co' };
    harness.gatewayCalls.calls.length = 0;
    const json = onlyJson(await harness.run());
    expect(json).toMatchObject({ listing_id: id, name: 'Alpha Listing & Co', state: 'active' });
    const [call] = harness.gatewayCalls.calls;
    expect(call?.method).toBe('GET');
    expect(new URL(String(call?.url)).pathname).toBe('/v1/listings/mine');
    expect(new URL(String(call?.url)).searchParams.get('name')).toBe('Alpha Listing & Co');
    expect(call?.url).toContain('%26');
    expect(header(call, 'Idempotency-Key')).toBeUndefined();
    expect(call?.body).toBeUndefined();
  });

  it('prefers the non-retired match over a retired listing of the same name', async () => {
    const oldId = await create('Reused name');
    await retire(oldId, 'retire-old-name');
    const newId = await create('Reused name');
    harness.parameters = { ...BY_NAME, listingLookupName: 'Reused name' };
    expect(onlyJson(await harness.run())['listing_id']).toBe(newId);
  });

  it('falls back to the newest retired match by listing_id', async () => {
    const first = await create('Only retired');
    await retire(first, 'retire-first-one');
    const second = await create('Only retired');
    await retire(second, 'retire-second-one');
    harness.parameters = { ...BY_NAME, listingLookupName: 'Only retired' };
    const json = onlyJson(await harness.run());
    expect(json['listing_id']).toBe(second);
    expect(json['state']).toBe('retired');
  });

  it('refuses locally with the 404 sentence when nothing matches', async () => {
    await create('Some listing');
    harness.parameters = { ...BY_NAME, listingLookupName: 'No such listing' };
    harness.gatewayCalls.calls.length = 0;
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('No listing with this ID belongs to this party');
    expect(error.description).toBe('Reason: listing.not_found');
    expect(harness.gatewayCalls.calls).toHaveLength(1);
    expect(new URL(String(harness.gatewayCalls.calls[0]?.url)).pathname).toBe('/v1/listings/mine');
  });

  it('refuses an empty lookup name before sending', async () => {
    harness.parameters = { ...BY_NAME, listingLookupName: '   ' };
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.description).toBe('Reason: listing.name');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });
});
