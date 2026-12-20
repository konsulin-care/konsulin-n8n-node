import { NodeApiError, NodeOperationError } from 'n8n-workflow';
import type { IHttpRequestOptions, INodeParameters } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness, onlyJson } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';
import { SELF } from '../../test/helpers/gateway-tokens';
import { gatewayErrorFault } from '../../test/mock-gateway/faults';

let harness: ActionHarness;

const LISTING: INodeParameters = {
  operation: 'createListing',
  listingName: 'Test listing',
  endpointUrl: 'https://n8n.example.com/channel',
};

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { ...LISTING };
  harness.items = [{ json: {} }];
});

function header(call: IHttpRequestOptions | undefined, name: string): string | undefined {
  return (call?.headers as Record<string, string> | undefined)?.[name];
}

function bodyOf(call: IHttpRequestOptions | undefined): unknown {
  return JSON.parse(Buffer.from(call?.body as Buffer).toString('utf8'));
}

/** Runs the node and returns the NodeOperationError it raised, with nothing sent. */
async function refusal(): Promise<NodeOperationError> {
  const error = await rejectionOf(harness.run(), NodeOperationError);
  expect(harness.gatewayCalls.calls).toEqual([]);
  return error;
}

describe('Create Listing', () => {
  it('posts the listing with the gateway defaults and outputs listing_id and state', async () => {
    const json = onlyJson(await harness.run());
    expect(json).toEqual({ listing_id: 'lst-test-1', state: 'active' });
    const [call] = harness.gatewayCalls.calls;
    expect(call?.method).toBe('POST');
    expect(call?.url).toBe(`${harness.mock.origin}/v1/listings`);
    expect(header(call, 'Authorization')).toMatch(/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    expect(header(call, 'Idempotency-Key')).toMatch(/^[0-9a-f-]{36}$/);
    expect(header(call, 'Content-Type')).toBe('application/json');
    expect(bodyOf(call)).toEqual({
      name: 'Test listing',
      endpoint_url: 'https://n8n.example.com/channel',
      price: 0,
      invocation: 'commodity',
      price_scope: 'party',
      metering: 'gateway',
      billing: 'one_time',
    });
    expect(harness.mock.listings).toMatchObject([{ partyId: SELF, name: 'Test listing' }]);
  });

  it('sends every field it was given, a price from an expression and a caller key', async () => {
    harness.parameters = {
      ...LISTING,
      listingDescription: 'A test listing',
      endpointUrl: 'https://n8n.example.com:8443/channel?tier=1',
      price: '={{ $json.price }}',
      invocation: 'webhook',
      mode: 'async',
      priceScope: 'user',
      metering: 'provider',
      listingIdempotencyKey: 'listing-0001',
    };
    harness.items = [{ json: { price: '1500' } }];
    expect(onlyJson(await harness.run())['listing_id']).toBe('lst-test-1');
    const [call] = harness.gatewayCalls.calls;
    expect(header(call, 'Idempotency-Key')).toBe('listing-0001');
    expect(bodyOf(call)).toEqual({
      name: 'Test listing',
      description: 'A test listing',
      endpoint_url: 'https://n8n.example.com:8443/channel?tier=1',
      price: 1500,
      invocation: 'webhook',
      mode: 'async',
      price_scope: 'user',
      metering: 'provider',
      billing: 'one_time',
    });
  });

  it('uses a fresh key per item', async () => {
    harness.parameters = { ...LISTING, listingName: '={{ $json.name }}' };
    harness.items = [{ json: { name: 'Listing one' } }, { json: { name: 'Listing two' } }];
    const items = await harness.run();
    expect(items.map((item) => item.json['listing_id'])).toEqual(['lst-test-1', 'lst-test-2']);
    const [first, second] = harness.gatewayCalls.calls.map((c) => header(c, 'Idempotency-Key'));
    expect(first).not.toBe(second);
  });

  it('keeps the key and the body across a retry after a 503', async () => {
    harness.mock.inject({ path: '/v1/listings' }, [{ status: 503 }]);
    expect(onlyJson(await harness.run())['state']).toBe('active');
    const calls = harness.gatewayCalls.calls;
    expect(calls).toHaveLength(2);
    expect(header(calls[0], 'Idempotency-Key')).toBe(header(calls[1], 'Idempotency-Key'));
    expect(calls[0]?.body).toEqual(calls[1]?.body);
    expect(header(calls[0], 'Authorization')).not.toBe(header(calls[1], 'Authorization'));
  });

  it('gets the stored answer when the gateway created the listing but the answer was lost', async () => {
    harness.mock.inject({ path: '/v1/listings' }, [{ dropResponse: true }]);
    expect(onlyJson(await harness.run())).toEqual({ listing_id: 'lst-test-1', state: 'active' });
    expect(harness.gatewayCalls.calls).toHaveLength(2);
    expect(harness.mock.listings).toHaveLength(1);
  });

  it('never outputs or reports the party token', async () => {
    const output = JSON.stringify(await harness.run());
    const token = String(header(harness.gatewayCalls.calls[0], 'Authorization')).slice(7);
    expect(output).not.toContain(token);
    harness.continueOnFail = true;
    harness.mock.inject({ path: '/v1/listings' }, [gatewayErrorFault(401, 'GW-AUTH-001')]);
    const failed = JSON.stringify(await harness.run());
    const second = String(header(harness.gatewayCalls.calls[1], 'Authorization')).slice(7);
    expect(failed).not.toContain(second);
  });
});

describe('Create Listing: validation before sending', () => {
  it.each([
    ['empty', ''],
    ['only whitespace', '   '],
    ['not text', '={{ 5 }}'],
  ])('refuses a name that is %s', async (_label, listingName) => {
    harness.parameters['listingName'] = listingName;
    const error = await refusal();
    expect(error.message).toBe('Name must not be empty');
    expect(error.description).toBe('Reason: listing.name');
  });

  it('refuses a description that is not text', async () => {
    harness.parameters['listingDescription'] = '={{ { a: 1 } }}';
    expect((await refusal()).description).toBe('Reason: listing.description');
  });

  it.each([
    '',
    'http://n8n.example.com/channel',
    'n8n.example.com/channel',
    '/channel',
    'https://user:pw@n8n.example.com/channel',
    'https://n8n.example.com/channel#part',
    'https://n8n.example.com/a b',
    'ftp://n8n.example.com/channel',
    `https://n8n.example.com/${'a'.repeat(2048)}`,
    '={{ 5 }}',
  ])('refuses the endpoint URL %j', async (endpointUrl) => {
    harness.parameters['endpointUrl'] = endpointUrl;
    const error = await refusal();
    expect(error.message).toBe(
      'Endpoint URL must be an absolute https URL without user info or fragment',
    );
    expect(error.description).toBe('Reason: listing.endpoint_url');
  });

  it.each([
    ['1.5', '={{ 1.5 }}'],
    ['-1', '={{ -1 }}'],
    ['"5.00"', '={{ "5.00" }}'],
    ['"$5"', '={{ "$5" }}'],
    ['"1e3"', '={{ "1e3" }}'],
    ['" 5"', '={{ " 5" }}'],
    ['""', '={{ "" }}'],
    ['a huge number', '={{ 2 ** 60 }}'],
    ['a boolean', '={{ true }}'],
  ])('refuses the price %s', async (_label, price) => {
    harness.parameters['price'] = price;
    const error = await refusal();
    expect(error.message).toBe(
      'Price must be a whole number of at least 0 in minor units, without a currency symbol',
    );
    expect(error.description).toBe('Reason: listing.price');
  });

  it.each([
    ['invocation', 'listing.invocation', 'Invocation must be commodity or webhook'],
    ['priceScope', 'listing.price_scope', 'Price Scope must be party or user'],
    ['metering', 'listing.metering', 'Metering must be gateway or provider'],
  ])('refuses an unknown %s', async (name, reason, message) => {
    harness.parameters[name] = '={{ "other" }}';
    const error = await refusal();
    expect(error.message).toBe(message);
    expect(error.description).toBe(`Reason: ${reason}`);
  });

  it('refuses an invalid Idempotency Key', async () => {
    harness.parameters['listingIdempotencyKey'] = 'short';
    expect((await refusal()).description).toBe('Reason: gateway.idempotency_key');
  });

  it('refuses an Idempotency Key that is not text', async () => {
    harness.parameters['listingIdempotencyKey'] = '={{ 12345678 }}';
    expect((await refusal()).description).toBe('Reason: gateway.idempotency_key');
  });
});

describe('Create Listing: gateway refusals', () => {
  it('reports a duplicate name (409 GW-PAY-008) with the gateway code', async () => {
    await harness.run();
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe(
      "A listing with this name already exists among this party's active listings",
    );
    expect(error.httpCode).toBe('409');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-PAY-008');
  });

  it('reports another 409 as a conflict', async () => {
    harness.mock.inject({ path: '/v1/listings' }, [gatewayErrorFault(409, 'GW-OTHER-001')]);
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('The same request is still in progress');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-OTHER-001');
  });

  it('reports 400 as an invalid listing with the gateway code', async () => {
    harness.mock.inject({ path: '/v1/listings' }, [gatewayErrorFault(400, 'GW-REQ-001')]);
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('The gateway refused the listing as invalid');
    expect(error.httpCode).toBe('400');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-REQ-001');
    expect(harness.gatewayCalls.calls).toHaveLength(1);
  });

  it('reports 401 as a refused party token', async () => {
    harness.credential = { ...harness.credential, kid: 'kid-not-registered' };
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe(
      "The gateway refused the party token; check the credential's signing key and Key ID",
    );
    expect(error.httpCode).toBe('401');
    expect(error.description).toBe('Reason: gateway.request; gateway code MOCK-AUTH');
    expect(harness.mock.listings).toEqual([]);
  });

  it('reports other statuses as Signed Request does', async () => {
    harness.mock.inject({ path: '/v1/listings' }, [gatewayErrorFault(403, 'GW-AUTH-002')]);
    const error = await rejectionOf(harness.run(), NodeApiError);
    expect(error.message).toBe('The gateway refused the listing request: this party is not active');
    expect(error.httpCode).toBe('403');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-AUTH-002');
  });

  it.each([
    ['not JSON', 'ok'],
    ['no listing_id', { state: 'active' }],
    ['an empty listing_id', { listing_id: '', state: 'active' }],
    ['no state', { listing_id: 'lst-test-9' }],
    ['an array', []],
  ])('refuses a 200 answer with %s', async (_label, body) => {
    harness.mock.inject({ path: '/v1/listings' }, [{ status: 200, body }]);
    const error = await rejectionOf(harness.run(), NodeOperationError);
    expect(error.message).toBe('The gateway answer holds no listing_id and state');
    expect(error.description).toBe('Reason: listing.response');
  });

  it('outputs an error item and goes on with Continue On Fail', async () => {
    harness.continueOnFail = true;
    harness.parameters = { ...LISTING, listingName: '={{ $json.name }}' };
    harness.items = [{ json: { name: 'Listing one' } }, { json: { name: 'Listing one' } }];
    const items = await harness.run();
    expect(items.map((item) => item.json)).toEqual([
      { listing_id: 'lst-test-1', state: 'active' },
      {
        error: "A listing with this name already exists among this party's active listings",
        reason: 'gateway.request',
        status: 409,
        gatewayCode: 'GW-PAY-008',
      },
    ]);
  });
});
