import { NodeApiError, NodeOperationError } from 'n8n-workflow';
import type { IHttpRequestOptions, INodeParameters } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness, onlyJson } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';
import { gatewayErrorFault } from '../../test/mock-gateway/faults';

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.items = [{ json: {} }];
});

function header(call: IHttpRequestOptions | undefined, name: string): string | undefined {
  return (call?.headers as Record<string, string> | undefined)?.[name];
}

function bodyOf(call: IHttpRequestOptions | undefined): Record<string, unknown> {
  return JSON.parse(Buffer.from(call?.body as Buffer).toString('utf8')) as Record<string, unknown>;
}

/** Creates a listing through the node and returns its listing_id. */
async function create(name: string, extra: INodeParameters = {}): Promise<string> {
  harness.parameters = {
    operation: 'createListing',
    listingName: name,
    endpointUrl: 'https://n8n.example.com/channel',
    ...extra,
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

function patches(): IHttpRequestOptions[] {
  return harness.gatewayCalls.calls.filter((call) => call.method === 'PATCH');
}

/** Runs the node and returns the NodeOperationError it raised, with nothing sent. */
async function refusal(): Promise<NodeOperationError> {
  const error = await rejectionOf(harness.run(), NodeOperationError);
  expect(harness.gatewayCalls.calls).toEqual([]);
  return error;
}

describe('Update Listing', () => {
  it('sends a signed PATCH with only the set fields and outputs the updated row', async () => {
    const id = await create('Test listing');
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'id',
      listingId: id,
      updateFields: {
        description: 'Changed',
        endpointUrl: 'https://n8n.example.com/new',
        price: 1500,
        state: 'paused',
      },
    };
    harness.gatewayCalls.calls.length = 0;

    const json = onlyJson(await harness.run());
    expect(json).toMatchObject({
      listing_id: id,
      description: 'Changed',
      endpoint_url: 'https://n8n.example.com/new',
      price: 1500,
      state: 'paused',
    });
    const [patch] = patches();
    expect(patch?.url).toBe(`${harness.mock.origin}/v1/listings/${id}`);
    expect(header(patch, 'Authorization')).toMatch(/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    expect(header(patch, 'Idempotency-Key')).toMatch(/^[0-9a-f-]{36}$/);
    expect(header(patch, 'Content-Type')).toBe('application/json');
    expect(bodyOf(patch)).toEqual({
      description: 'Changed',
      endpoint_url: 'https://n8n.example.com/new',
      price: 1500,
      state: 'paused',
    });
  });

  it('sends mode and quota and uses the caller Idempotency-Key', async () => {
    const id = await create('Webhook listing', {
      invocation: 'webhook',
      mode: 'async',
      billing: 'subscription',
      period: 'month',
      metering: 'gateway',
    });
    harness.parameters = {
      operation: 'signedRequest',
      method: 'PATCH',
      path: `/v1/listings/${id}`,
      sendBody: true,
      jsonBody: '{"state":"paused"}',
      idempotencyKey: 'pause-for-mode',
    };
    await harness.run();
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'id',
      listingId: id,
      updateFields: { mode: 'sync', quota: '25' },
      updateIdempotencyKey: 'update-key-0001',
    };
    harness.gatewayCalls.calls.length = 0;

    const json = onlyJson(await harness.run());
    expect(json).toMatchObject({ mode: 'sync', quota: 25 });
    const [patch] = patches();
    expect(header(patch, 'Idempotency-Key')).toBe('update-key-0001');
    expect(bodyOf(patch)).toEqual({ mode: 'sync', quota: 25 });
  });

  it('keeps the key and the body across a retry after a 503', async () => {
    const id = await create('Retry listing');
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'id',
      listingId: id,
      updateFields: { price: 200 },
    };
    harness.mock.inject({ method: 'PATCH', path: `/v1/listings/${id}` }, [{ status: 503 }]);
    harness.gatewayCalls.calls.length = 0;

    expect(onlyJson(await harness.run())['price']).toBe(200);
    const sent = patches();
    expect(sent).toHaveLength(2);
    expect(header(sent[0], 'Idempotency-Key')).toBe(header(sent[1], 'Idempotency-Key'));
    expect(sent[0]?.body).toEqual(sent[1]?.body);
    expect(header(sent[0], 'Authorization')).not.toBe(header(sent[1], 'Authorization'));
  });

  it('resolves a listing by exact name and patches its ID', async () => {
    const id = await create('Named listing');
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'name',
      listingLookupName: 'Named listing',
      updateFields: { price: 300 },
    };
    harness.gatewayCalls.calls.length = 0;

    expect(onlyJson(await harness.run())['price']).toBe(300);
    const [lookup] = harness.gatewayCalls.calls;
    expect(lookup?.method).toBe('GET');
    expect(new URL(String(lookup?.url)).pathname).toBe('/v1/listings/mine');
    const [patch] = patches();
    expect(patch?.url).toBe(`${harness.mock.origin}/v1/listings/${id}`);
    expect(bodyOf(patch)).toEqual({ price: 300 });
  });
});

describe('Update Listing: refusals before the PATCH', () => {
  it('refuses an empty updateFields with nothing sent', async () => {
    harness.parameters = { operation: 'updateListing', listingSelector: 'id', listingId: 'x' };
    const error = await refusal();
    expect(error.message).toBe('Set at least one field to update');
    expect(error.description).toBe('Reason: listing.update_empty');
  });

  it.each([
    ['endpointUrl', 'http://n8n.example.com/x', 'listing.endpoint_url'],
    ['price', -1, 'listing.price'],
    ['mode', 'event', 'listing.mode'],
    ['state', 'deleted', 'listing.state'],
    ['quota', 1.5, 'listing.quota'],
    ['description', 5, 'listing.description'],
  ])('refuses the invalid %s value with nothing sent', async (name, value, reason) => {
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'id',
      listingId: 'lst-test-1',
      updateFields: { [name]: value },
    };
    const error = await refusal();
    expect(error.description).toBe(`Reason: ${reason}`);
  });

  it('refuses a name matching only retired listings with listing.retired and no PATCH', async () => {
    const id = await create('Retired listing');
    await retire(id, 'retire-for-update');
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'name',
      listingLookupName: 'Retired listing',
      updateFields: { price: 400 },
    };
    harness.gatewayCalls.calls.length = 0;

    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('The listing is retired and cannot be updated');
    expect(error.description).toBe('Reason: listing.retired');
    expect(patches()).toEqual([]);
  });

  it('refuses a name with no match locally like a 404', async () => {
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'name',
      listingLookupName: 'Missing listing',
      updateFields: { price: 400 },
    };
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('No listing with this ID belongs to this party');
    expect(error.description).toBe('Reason: listing.not_found');
    expect(patches()).toEqual([]);
  });
});

describe('Update Listing: gateway refusals', () => {
  it('reports 400 as a listing NodeApiError mentioning mode changes only while paused', async () => {
    const id = await create('Active webhook', { invocation: 'webhook', mode: 'async' });
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'id',
      listingId: id,
      updateFields: { mode: 'sync' },
    };
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe(
      'The gateway refused the listing as invalid; mode changes only while paused',
    );
    expect(error.httpCode).toBe('400');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-PAY-006');
  });

  it('reports a 404 as a listing NodeApiError with status and gateway code', async () => {
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'id',
      listingId: 'lst-missing',
      updateFields: { price: 100 },
    };
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('No listing with this ID belongs to this party');
    expect(error.httpCode).toBe('404');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-PAY-005');
  });

  it('reports a 422 on a reused key with a different body', async () => {
    const id = await create('Idempotent listing');
    const base: INodeParameters = {
      operation: 'updateListing',
      listingSelector: 'id',
      listingId: id,
      updateIdempotencyKey: 'same-update-key',
    };
    harness.parameters = { ...base, updateFields: { price: 10 } };
    await harness.run();
    harness.parameters = { ...base, updateFields: { price: 11 } };
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('This Idempotency Key was already used with a different request');
    expect(error.httpCode).toBe('422');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-HOOK-008');
  });

  it('reports an injected 400 with its gateway code', async () => {
    const id = await create('Injected listing');
    harness.mock.inject({ method: 'PATCH', path: `/v1/listings/${id}` }, [
      gatewayErrorFault(400, 'GW-PAY-006'),
    ]);
    harness.parameters = {
      operation: 'updateListing',
      listingSelector: 'id',
      listingId: id,
      updateFields: { price: 1 },
    };
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.httpCode).toBe('400');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-PAY-006');
  });
});
