import { NodeOperationError } from 'n8n-workflow';
import { beforeEach, describe, expect, it } from 'vitest';

import { ActionHarness, onlyJson } from '../../test/helpers/action';
import { rejectionOf } from '../../test/helpers/errors';

let harness: ActionHarness;
let reply: string;

beforeEach(() => {
  harness = new ActionHarness();
  harness.parameters = { operation: 'sealResult' };
  reply = harness.handle();
});

/** The decoded `data` of the envelope the run sealed for the caller. */
async function sealedData(): Promise<Buffer> {
  const jwe = onlyJson(await harness.run())['jwe'] as string;
  return Buffer.from(harness.openAtCaller(jwe)['data'] as string, 'base64');
}

async function refusalOf(): Promise<NodeOperationError> {
  return await rejectionOf(harness.run(), NodeOperationError);
}

describe('result sources', () => {
  it('seals text as UTF-8', async () => {
    harness.parameters = { operation: 'sealResult', dataSource: 'text', text: 'grüße' };
    harness.items = [{ json: { konsulin: { reply } } }];
    expect((await sealedData()).toString('utf8')).toBe('grüße');
  });

  it('seals text from an expression evaluated for the item', async () => {
    harness.parameters = { operation: 'sealResult', dataSource: 'text', text: '={{ $json.say }}' };
    harness.items = [{ json: { say: 'per item', konsulin: { reply } } }];
    expect((await sealedData()).toString('utf8')).toBe('per item');
  });

  it('seals the exact bytes of a binary property', async () => {
    harness.parameters = { operation: 'sealResult', dataSource: 'binary', binaryProperty: 'file' };
    const bytes = Buffer.from([0, 1, 2, 253, 254, 255]);
    harness.items = [
      {
        json: { konsulin: { reply } },
        binary: { file: { data: bytes.toString('base64'), mimeType: 'application/pdf' } },
      },
    ];
    expect(await sealedData()).toEqual(bytes);
  });

  it('seals JSON null and strings as JSON', async () => {
    harness.items = [{ json: { result: null, konsulin: { reply } } }];
    expect((await sealedData()).toString('utf8')).toBe('null');
    harness.items = [{ json: { result: 'text', konsulin: { reply } } }];
    expect((await sealedData()).toString('utf8')).toBe('"text"');
  });
});

describe('result source refusals', () => {
  it('refuses a missing field before any gateway request', async () => {
    harness.items = [{ json: { other: 1, konsulin: { reply } } }];
    const error = await refusalOf();
    expect(error.message).toBe('The JSON field holds no value on this item');
    expect(error.description).toBe('Reason: result.field');
    expect(harness.gatewayCalls.calls).toEqual([]);
  });

  it('refuses a dotted path through a value that is not an object', async () => {
    harness.parameters['jsonField'] = 'result.answer.deeper';
    harness.items = [{ json: { result: { answer: 'text' }, konsulin: { reply } } }];
    expect((await refusalOf()).description).toBe('Reason: result.field');
  });

  it('refuses a field that holds undefined', async () => {
    harness.items = [{ json: { result: undefined, konsulin: { reply } } }];
    expect((await refusalOf()).description).toBe('Reason: result.field');
  });

  it('refuses an empty field name', async () => {
    harness.parameters['jsonField'] = '';
    harness.items = [{ json: { result: 1, konsulin: { reply } } }];
    expect((await refusalOf()).description).toBe('Reason: result.field');
  });

  it('refuses a value JSON cannot represent', async () => {
    const circular: Record<string, unknown> = {};
    circular['self'] = circular;
    harness.items = [{ json: { result: circular, konsulin: { reply } } }];
    expect((await refusalOf()).message).toBe('The JSON field value cannot be serialized as JSON');
  });

  it('refuses text that is not a string', async () => {
    harness.parameters = { operation: 'sealResult', dataSource: 'text', text: '={{ 42 }}' };
    harness.items = [{ json: { konsulin: { reply } } }];
    expect((await refusalOf()).message).toBe('Text must be a string');
  });

  it('refuses an unknown result source', async () => {
    harness.parameters = { operation: 'sealResult', dataSource: 'somewhere' };
    harness.items = [{ json: { konsulin: { reply } } }];
    expect((await refusalOf()).description).toBe('Reason: result.source');
  });

  it("passes n8n's refusal of a missing binary property through", async () => {
    harness.parameters = { operation: 'sealResult', dataSource: 'binary' };
    harness.items = [{ json: { konsulin: { reply } } }];
    expect((await refusalOf()).message).toBe('No binary data property "data" exists');
  });

  it('refuses a result over 393 216 bytes', async () => {
    harness.parameters = { operation: 'sealResult', dataSource: 'text', text: 'x'.repeat(393_217) };
    harness.items = [{ json: { konsulin: { reply } } }];
    const error = await refusalOf();
    expect(error.message).toBe('The result exceeds the size limit of 393 216 bytes');
    expect(error.description).toBe('Reason: envelope.data_size');
  });
});
