import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import type { INodeProperties, INodePropertyOptions } from 'n8n-workflow';
import { describe, expect, it } from 'vitest';

import { readInboundConfig } from '../../lib/inbound/config';
import { EVENT_PURPOSES } from '../../lib/tokens/kinds';
import { evaluateWebhookField } from '../../test/helpers/n8n-workflow';
import { konsulinGatewayApiTest } from '../shared/credential-test';
import { KonsulinTrigger } from './KonsulinTrigger.node';

const trigger = new KonsulinTrigger();
const { description } = trigger;

function property(name: string): INodeProperties {
  const found = description.properties.find((candidate) => candidate.name === name);
  if (found === undefined) throw new Error(`no property ${name}`);
  return found;
}

function optionValues(name: string): unknown[] {
  return (property(name).options as INodePropertyOptions[]).map((option) => option.value);
}

describe('Konsulin Trigger description', () => {
  it('is a trigger named konsulinTrigger with no inputs and one main output', () => {
    expect(description).toMatchObject({
      displayName: 'Konsulin Trigger',
      name: 'konsulinTrigger',
      group: ['trigger'],
      version: 1,
      inputs: [],
      outputs: ['main'],
      defaults: { name: 'Konsulin Trigger' },
    });
  });

  it('has light and dark icons that exist', () => {
    expect(description.icon).toEqual({
      light: 'file:konsulin.svg',
      dark: 'file:konsulin.dark.svg',
    });
    for (const file of ['konsulin.svg', 'konsulin.dark.svg']) {
      expect(existsSync(join(__dirname, file)), file).toBe(true);
    }
  });

  it('requires the Konsulin Gateway API credential, tested by the node', () => {
    expect(description.credentials).toEqual([
      { name: 'konsulinGatewayApi', required: true, testedBy: 'konsulinGatewayApiTest' },
    ]);
    expect(trigger.methods.credentialTest.konsulinGatewayApiTest).toBe(konsulinGatewayApiTest);
  });

  it('declares one POST webhook whose silent fallback is 500 and never echoes data', () => {
    expect(description.webhooks).toHaveLength(1);
    expect(description.webhooks?.[0]).toMatchObject({
      name: 'default',
      httpMethod: 'POST',
      path: 'konsulin',
      responseCode: '={{500}}',
      responseData: 'noData',
    });
    expect(evaluateWebhookField(trigger, {}, 'responseCode')).toBe(500);
  });

  it.each([
    ['invocation', 'immediately'],
    ['invocation', 'node'],
    ['event', 'immediately'],
    ['event', 'node'],
  ])(
    'answers kind %s / respond %s in the response mode the inbound pipeline expects',
    (kind, respond) => {
      const settings = readInboundConfig({
        partyId: 'pty-test-provider',
        accept: kind,
        respond,
        service: 'svc-test',
        senderPolicy: { mode: 'any' },
        dataFormat: 'json',
        eventPurposes: ['service-result'],
      });
      expect(settings?.kind).toBe(kind);
      expect(evaluateWebhookField(trigger, { kind, respond }, 'responseMode')).toBe(
        kind === 'event' ? 'onReceived' : 'responseNode',
      );
    },
  );

  it('defaults to an invocation answered by the workflow', () => {
    expect(evaluateWebhookField(trigger, {}, 'responseMode')).toBe('responseNode');
  });

  it('uses the kind as its subtitle', () => {
    expect(description.subtitle).toBe('={{$parameter["kind"]}}');
  });

  it('never depends on the Respond to Webhook node', () => {
    const sources = readdirSync(__dirname).filter(
      (file) => file.endsWith('.ts') && !file.endsWith('.test.ts'),
    );
    for (const file of sources) {
      expect(readFileSync(join(__dirname, file), 'utf8'), file).not.toMatch(/respondToWebhook/i);
    }
  });

  it('completes the webhook lifecycle without registering anything remotely', async () => {
    const methods = trigger.webhookMethods.default;
    const context = {} as never;
    expect(await methods.checkExists.call(context)).toBe(true);
    expect(await methods.create.call(context)).toBe(true);
    expect(await methods.delete.call(context)).toBe(true);
  });
});

describe('Konsulin Trigger parameters', () => {
  it('warns that the sender is gateway-asserted and that executions must not be saved', () => {
    const notices = description.properties
      .filter((field) => field.type === 'notice')
      .map((field) => field.displayName);
    expect(notices.join('\n')).toMatch(/a valid signature is not an authorization/);
    expect(notices.join('\n')).toMatch(/save no successful, failed or manual executions/);
  });

  it('offers Kind with Invocation and Gateway Event, defaulting to invocation', () => {
    expect(optionValues('kind')).toEqual(['invocation', 'event']);
    expect(property('kind').default).toBe('invocation');
    const options = property('kind').options as INodePropertyOptions[];
    expect(options[0]).toMatchObject({
      name: 'Invocation',
      description: 'A sealed envelope; the signed mode claim says async or sync',
    });
    expect(options[1]).toMatchObject({ name: 'Gateway Event' });
  });

  it('asks invocations for a service, a sender policy, a rate limit and a data format', () => {
    for (const name of [
      'service',
      'senderPolicy',
      'maxPerSenderPerMinute',
      'maxAgeSeconds',
      'dataFormat',
    ]) {
      expect(property(name).displayOptions, name).toEqual({ hide: { kind: ['event'] } });
    }
    expect(property('service')).toMatchObject({ type: 'string', required: true });
    expect(optionValues('senderPolicy')).toEqual(['allowlist', 'any']);
    expect(property('senderPolicy').default).toBe('allowlist');
    expect(property('maxPerSenderPerMinute')).toMatchObject({ type: 'number', default: 60 });
    expect(optionValues('dataFormat')).toEqual(['json', 'text', 'binary']);
    expect(property('dataFormat').default).toBe('json');
  });

  it('asks for allowed senders only under the allowlist policy', () => {
    expect(property('senders')).toMatchObject({
      type: 'string',
      required: true,
      displayOptions: { show: { senderPolicy: ['allowlist'] }, hide: { kind: ['event'] } },
    });
  });

  it('bounds the envelope age to 1..900 seconds, 300 by default', () => {
    expect(property('maxAgeSeconds')).toMatchObject({
      type: 'number',
      default: 300,
      typeOptions: { minValue: 1, maxValue: 900 },
    });
  });

  it('offers respond for invocations only, noting async deliveries', () => {
    expect(optionValues('respond')).toEqual(['immediately', 'node']);
    expect(property('respond')).toMatchObject({
      default: 'immediately',
      displayOptions: { show: { kind: ['invocation'] } },
    });
    expect(property('respond').description).toMatch(/async deliveries only/i);
  });

  it('accepts the four gateway event purposes, for events only', () => {
    const field = property('eventPurposes');
    expect(field).toMatchObject({
      type: 'multiOptions',
      displayOptions: { show: { kind: ['event'] } },
    });
    expect([...optionValues('eventPurposes')].sort()).toEqual([...EVENT_PURPOSES].sort());
    expect([...(field.default as string[])].sort()).toEqual([...EVENT_PURPOSES].sort());
  });
});
