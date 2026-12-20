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

describe('Create Listing: billing and period', () => {
  it('sends billing one_time by default', async () => {
    await harness.run();
    expect(bodyOf(harness.gatewayCalls.calls[0])).toMatchObject({ billing: 'one_time' });
    expect(bodyOf(harness.gatewayCalls.calls[0])).not.toHaveProperty('period');
  });

  it.each(['one_time', 'per_use'])('sends the chosen billing %s', async (billing) => {
    harness.parameters = { ...LISTING, billing };
    expect(onlyJson(await harness.run())['listing_id']).toBe('lst-test-1');
    const body = bodyOf(harness.gatewayCalls.calls[0]);
    expect(body['billing']).toBe(billing);
    expect(body).not.toHaveProperty('period');
  });

  it.each(['month', 'quarter', 'year'])(
    'a subscription listing sends its period %s',
    async (period) => {
      harness.parameters = { ...LISTING, billing: 'subscription', period };
      expect(onlyJson(await harness.run())['listing_id']).toBe('lst-test-1');
      const body = bodyOf(harness.gatewayCalls.calls[0]);
      expect(body).toMatchObject({ billing: 'subscription', period });
    },
  );

  it('never sends period when billing is not subscription', async () => {
    harness.parameters = { ...LISTING, billing: 'per_use', period: 'month' };
    await harness.run();
    expect(bodyOf(harness.gatewayCalls.calls[0])).not.toHaveProperty('period');
  });

  it('refuses a subscription listing with a missing period', async () => {
    harness.parameters = { ...LISTING, billing: 'subscription' };
    const error = await refusal();
    expect(error.message).toBe('Period must be month, quarter or year');
    expect(error.description).toBe('Reason: listing.period');
  });

  it.each([
    ['empty', ''],
    ['another value', '={{ "week" }}'],
    ['not text', '={{ 5 }}'],
  ])('refuses a subscription listing with a period that is %s', async (_label, period) => {
    harness.parameters = { ...LISTING, billing: 'subscription', period };
    const error = await refusal();
    expect(error.message).toBe('Period must be month, quarter or year');
    expect(error.description).toBe('Reason: listing.period');
  });

  it.each([
    ['empty', ''],
    ['another value', '={{ "recurring" }}'],
    ['not text', '={{ 5 }}'],
  ])('refuses an invalid billing that is %s and sends nothing', async (_label, billing) => {
    harness.parameters = { ...LISTING, billing };
    const error = await refusal();
    expect(error.message).toBe('Billing must be one_time, per_use or subscription');
    expect(error.description).toBe('Reason: listing.billing');
  });
});
