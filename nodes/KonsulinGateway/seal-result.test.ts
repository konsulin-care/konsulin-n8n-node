import type { IExecuteFunctions } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { exportPublicJwk, jwkThumbprint } from '../../lib/keys/jwk';
import { ActionHarness, onlyJson } from '../../test/helpers/action';
import { CALLER, NOW, SELF, SERVICE } from '../../test/helpers/gateway-tokens';
import { KonsulinGateway } from './KonsulinGateway.node';

let harness: ActionHarness;

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { operation: 'sealResult' };
});

/** One item carrying a reply handle, plus `json`. */
function itemWith(json: Record<string, unknown>, handle = harness.handle()) {
  return { json: { ...json, konsulin: { reply: handle } } };
}

describe('Seal Result', () => {
  it('outputs a JWE and application/jose, paired with its input item', async () => {
    harness.items = [itemWith({ result: { answer: 42 } })];
    const output = await harness.run();
    expect(output).toHaveLength(1);
    expect(output[0]?.pairedItem).toEqual({ item: 0 });
    const json = onlyJson(output);
    expect(Object.keys(json).sort()).toEqual(['contentType', 'jwe']);
    expect(json['contentType']).toBe('application/jose');
    expect(json['jwe']).toMatch(/^[\w-]+\.\.[\w-]+\.[\w-]+\.[\w-]+$/);
  });

  it("seals to the caller's key a wrapper from us to the caller for the service", async () => {
    harness.items = [itemWith({ result: { answer: 42 } })];
    const jwe = String(onlyJson(await harness.run())['jwe']);
    const wrapper = harness.openAtCaller(jwe);
    expect(Object.keys(wrapper)).toEqual(['v', 'from', 'to', 'service', 'iat', 'nonce', 'data']);
    expect(wrapper).toMatchObject({ v: 1, from: SELF, to: CALLER, service: SERVICE, iat: NOW });
    expect(wrapper['nonce']).toMatch(/^[\w-]{22}$/);
  });

  it('puts the JSON of the field in data as standard padded base64', async () => {
    harness.items = [itemWith({ result: { answer: 'ok?>' } })];
    const wrapper = harness.openAtCaller(String(onlyJson(await harness.run())['jwe']));
    const expected = Buffer.from('{"answer":"ok?>"}', 'utf8').toString('base64');
    expect(expected).toMatch(/[+/=]/);
    expect(wrapper['data']).toBe(expected);
  });

  it('reads nested fields with dots', async () => {
    harness.parameters['jsonField'] = 'result.answer';
    harness.items = [itemWith({ result: { answer: [1, 'two'] } })];
    const wrapper = harness.openAtCaller(String(onlyJson(await harness.run())['jwe']));
    expect(Buffer.from(String(wrapper['data']), 'base64').toString('utf8')).toBe('[1,"two"]');
  });

  it("names the caller's encryption key in the header and fetched it from the gateway", async () => {
    harness.items = [itemWith({ result: 1 })];
    const jwe = String(onlyJson(await harness.run())['jwe']);
    const encJwk = exportPublicJwk(harness.caller.encPublicKey as never);
    expect(ActionHarness.headerOf(jwe)).toMatchObject({
      alg: 'ECDH-ES',
      enc: 'A256GCM',
      kid: jwkThumbprint(encJwk),
    });
    const [call] = harness.gatewayCalls.calls;
    expect(call?.url).toBe(`${harness.mock.origin}/v1/parties/${CALLER}/jwks`);
    expect(call?.method).toBe('GET');
  });

  it('draws a fresh nonce and envelope for every item', async () => {
    const handle = harness.handle();
    harness.items = [itemWith({ result: 'same' }, handle), itemWith({ result: 'same' }, handle)];
    const output = await harness.run();
    expect(output.map((item) => item.pairedItem)).toEqual([{ item: 0 }, { item: 1 }]);
    const [first, second] = output.map((item) => item.json['jwe'] as string);
    expect(first).not.toBe(second);
    const nonces = [first, second].map((jwe) => harness.openAtCaller(String(jwe))['nonce']);
    expect(nonces[0]).not.toBe(nonces[1]);
  });

  it('runs as KonsulinGateway.execute on the n8n execute context', async () => {
    harness.items = [itemWith({ result: 'x' })];
    const context = harness.context() as unknown as IExecuteFunctions;
    const [output] = await new KonsulinGateway().execute.call(context);
    expect(output?.[0]?.json['contentType']).toBe('application/jose');
  });

  it('never outputs the reply handle or the plaintext', async () => {
    const handle = harness.handle();
    harness.items = [itemWith({ result: 'plain-result-text' }, handle)];
    const text = JSON.stringify(await harness.run());
    expect(text).not.toContain(handle);
    expect(text).not.toContain('plain-result-text');
  });
});
