import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import type { INodeProperties, INodePropertyOptions } from 'n8n-workflow';
import { describe, expect, it } from 'vitest';

import { konsulinGatewayApiTest } from '../shared/credential-test';
import { KonsulinGateway } from './KonsulinGateway.node';

const node = new KonsulinGateway();
const { description } = node;

const REPLY_OPERATIONS = ['respond', 'sealResult', 'sendResult'];
const WRITE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

function property(name: string): INodeProperties {
  const found = description.properties.find((candidate) => candidate.name === name);
  if (found === undefined) throw new Error(`no property ${name}`);
  return found;
}

function options(name: string): INodePropertyOptions[] {
  return property(name).options as INodePropertyOptions[];
}

function optionValues(name: string): unknown[] {
  return options(name).map((option) => option.value);
}

function shownFor(name: string): unknown {
  return property(name).displayOptions?.show;
}

describe('Konsulin Gateway description', () => {
  it('is an action node named konsulinGateway with one main input and output', () => {
    expect(description).toMatchObject({
      displayName: 'Konsulin Gateway',
      name: 'konsulinGateway',
      group: ['transform'],
      version: 1,
      inputs: ['main'],
      outputs: ['main'],
      defaults: { name: 'Konsulin Gateway' },
      subtitle: '={{$parameter["operation"]}}',
    });
    expect(description.description).toMatch(/gateway/i);
  });

  it('shares the Konsulin icons, which exist', () => {
    expect(description.icon).toEqual({
      light: 'file:../KonsulinTrigger/konsulin.svg',
      dark: 'file:../KonsulinTrigger/konsulin.dark.svg',
    });
    for (const file of ['konsulin.svg', 'konsulin.dark.svg']) {
      expect(existsSync(resolve(__dirname, '..', 'KonsulinTrigger', file)), file).toBe(true);
    }
  });

  it('requires the Konsulin Gateway API credential, tested like the trigger', () => {
    expect(description.credentials).toEqual([
      { name: 'konsulinGatewayApi', required: true, testedBy: 'konsulinGatewayApiTest' },
    ]);
    expect(node.methods.credentialTest.konsulinGatewayApiTest).toBe(konsulinGatewayApiTest);
  });

  it('declares usableAsTool, as the strict community lint requires', () => {
    expect(description.usableAsTool).toBe(true);
  });

  it('never depends on the Respond to Webhook node', () => {
    const sources = readdirSync(__dirname, { recursive: true, encoding: 'utf8' }).filter(
      (file) => file.endsWith('.ts') && !file.endsWith('.test.ts'),
    );
    expect(sources.length).toBeGreaterThan(0);
    for (const file of sources) {
      expect(readFileSync(join(__dirname, file), 'utf8'), file).not.toMatch(/respondToWebhook/i);
    }
  });
});

describe('Konsulin Gateway operations', () => {
  it('offers Respond, Seal Result, Send Result, Signed Request and the listing operations', () => {
    expect(optionValues('operation')).toEqual([
      'respond',
      'sealResult',
      'sendResult',
      'signedRequest',
      'createListing',
      'getListing',
      'listMyListings',
      'updateListing',
    ]);
    for (const option of options('operation')) {
      expect(option.action, String(option.value)).toMatch(/\S/);
    }
    expect(property('operation')).toMatchObject({
      type: 'options',
      noDataExpression: true,
      default: 'sendResult',
    });
  });

  it('reads the reply handle from the trigger item by default, for reply operations', () => {
    expect(property('replyHandle')).toMatchObject({
      type: 'string',
      required: true,
      default: '={{ $json.konsulin.reply }}',
    });
    expect(shownFor('replyHandle')).toEqual({ operation: REPLY_OPERATIONS });
  });

  it('takes the result from a JSON field, text or a binary property', () => {
    expect(optionValues('dataSource')).toEqual(['jsonField', 'text', 'binary']);
    expect(property('dataSource').default).toBe('jsonField');
    expect(shownFor('dataSource')).toEqual({ operation: ['sealResult', 'sendResult'] });
    expect(property('jsonField')).toMatchObject({
      type: 'string',
      required: true,
      default: 'result',
    });
    expect(shownFor('jsonField')).toMatchObject({ dataSource: ['jsonField'] });
    expect(property('text')).toMatchObject({ type: 'string', default: '' });
    expect(shownFor('text')).toMatchObject({ dataSource: ['text'] });
    expect(property('binaryProperty')).toMatchObject({ type: 'string', default: 'data' });
    expect(shownFor('binaryProperty')).toMatchObject({ dataSource: ['binary'] });
  });

  it('offers a Quota Remaining value on Send Result only', () => {
    expect(property('quotaRemaining')).toMatchObject({ type: 'string', default: '' });
    expect(shownFor('quotaRemaining')).toEqual({ operation: ['sendResult'] });
  });

  it('responds 200, 402, 429 or 503, acknowledging by default', () => {
    expect(optionValues('status')).toEqual([200, 402, 429, 503]);
    expect(property('status').default).toBe(200);
    expect(shownFor('status')).toEqual({ operation: ['respond'] });
  });

  it('sends a method, a /v1/ path and query parameters on Signed Request', () => {
    expect(optionValues('method')).toEqual(['GET', ...WRITE_METHODS]);
    expect(property('method').default).toBe('GET');
    expect(property('path')).toMatchObject({ type: 'string', required: true, placeholder: '/v1/' });
    expect(property('queryParameters')).toMatchObject({
      type: 'fixedCollection',
      typeOptions: { multipleValues: true },
    });
    for (const name of ['method', 'path', 'queryParameters']) {
      expect(shownFor(name), name).toEqual({ operation: ['signedRequest'] });
    }
  });

  it('offers a required JSON body and an Idempotency-Key for writes only', () => {
    expect(property('sendBody')).toMatchObject({ type: 'boolean', default: false });
    expect(shownFor('sendBody')).toEqual({ operation: ['signedRequest'], method: WRITE_METHODS });
    expect(property('jsonBody')).toMatchObject({ type: 'json', required: true });
    expect(shownFor('jsonBody')).toEqual({
      operation: ['signedRequest'],
      method: WRITE_METHODS,
      sendBody: [true],
    });
    expect(property('idempotencyKey')).toMatchObject({ type: 'string', default: '' });
    expect(shownFor('idempotencyKey')).toEqual({
      operation: ['signedRequest'],
      method: WRITE_METHODS,
    });
  });

  it('takes the listing fields on Create Listing, with the gateway defaults', () => {
    expect(property('listingName')).toMatchObject({ type: 'string', required: true, default: '' });
    expect(property('listingDescription')).toMatchObject({ type: 'string', default: '' });
    expect(property('endpointUrl')).toMatchObject({ type: 'string', required: true, default: '' });
    expect(property('price')).toMatchObject({
      type: 'number',
      required: true,
      default: 0,
      typeOptions: { minValue: 0, numberPrecision: 0 },
    });
    expect(optionValues('invocation')).toEqual(['commodity', 'webhook']);
    expect(property('invocation').default).toBe('commodity');
    expect(optionValues('priceScope')).toEqual(['party', 'user']);
    expect(property('priceScope').default).toBe('party');
    expect(optionValues('metering')).toEqual(['gateway', 'provider']);
    expect(property('metering').default).toBe('gateway');
    expect(property('listingIdempotencyKey')).toMatchObject({ type: 'string', default: '' });
    for (const name of [
      'listingName',
      'listingDescription',
      'endpointUrl',
      'price',
      'invocation',
      'priceScope',
      'metering',
      'listingIdempotencyKey',
    ]) {
      expect(shownFor(name), name).toEqual({ operation: ['createListing'] });
    }
  });

  it('gives every parameter a unique name', () => {
    const names = description.properties.map((field) => field.name);
    expect(new Set(names).size).toBe(names.length);
  });
});
