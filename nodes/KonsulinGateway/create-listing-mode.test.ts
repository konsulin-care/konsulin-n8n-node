import { NodeOperationError } from 'n8n-workflow';
import type { IHttpRequestOptions, INodeParameters } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness, onlyJson } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';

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

function bodyOf(call: IHttpRequestOptions | undefined): Record<string, unknown> {
  return JSON.parse(Buffer.from(call?.body as Buffer).toString('utf8')) as Record<string, unknown>;
}

/** Runs the node and returns the NodeOperationError it raised, with nothing sent. */
async function refusal(): Promise<NodeOperationError> {
  const error = await rejectionOf(harness.run(), NodeOperationError);
  expect(harness.gatewayCalls.calls).toEqual([]);
  return error;
}

describe('Create Listing: mode', () => {
  it.each(['sync', 'async'])('a webhook listing posts the chosen mode %s', async (mode) => {
    harness.parameters = { ...LISTING, invocation: 'webhook', mode };
    expect(onlyJson(await harness.run())['listing_id']).toBe('lst-test-1');
    const [call] = harness.gatewayCalls.calls;
    expect(bodyOf(call)).toMatchObject({ invocation: 'webhook', mode });
  });

  it.each(['sync', 'async'])(
    'a commodity listing never sends mode even when %s is set',
    async (mode) => {
      harness.parameters = { ...LISTING, invocation: 'commodity', mode };
      await harness.run();
      const body = bodyOf(harness.gatewayCalls.calls[0]);
      expect(body['invocation']).toBe('commodity');
      expect(body).not.toHaveProperty('mode');
    },
  );

  it('refuses a webhook listing with a missing mode', async () => {
    harness.parameters = { ...LISTING, invocation: 'webhook' };
    const error = await refusal();
    expect(error.message).toBe('Mode must be sync or async');
    expect(error.description).toBe('Reason: listing.mode');
  });

  it.each([
    ['empty', ''],
    ['another value', '={{ "event" }}'],
    ['not text', '={{ 5 }}'],
  ])('refuses a webhook listing with a mode that is %s', async (_label, mode) => {
    harness.parameters = { ...LISTING, invocation: 'webhook', mode };
    const error = await refusal();
    expect(error.message).toBe('Mode must be sync or async');
    expect(error.description).toBe('Reason: listing.mode');
  });
});
