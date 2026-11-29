import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { decodeData } from './data-format';
import { InboundRefusal } from './refusal';

describe('decodeData', () => {
  it('parses JSON and wipes the decrypted bytes', () => {
    const bytes = Buffer.from('{"a":1}', 'utf8');
    expect(decodeData(bytes, 'json')).toEqual({ value: { a: 1 } });
    expect(bytes.every((byte) => byte === 0)).toBe(true);
    expect(decodeData(Buffer.from('null', 'utf8'), 'json')).toEqual({ value: null });
  });

  it('decodes text and wipes the decrypted bytes', () => {
    const bytes = Buffer.from('ok', 'utf8');
    expect(decodeData(bytes, 'text')).toEqual({ value: 'ok' });
    expect(bytes.every((byte) => byte === 0)).toBe(true);
  });

  it('hands binary data over as the same bytes, with no item value', () => {
    const bytes = Buffer.from([1, 2, 3]);
    const decoded = decodeData(bytes, 'binary');
    expect(decoded).toEqual({ binary: bytes });
    expect('binary' in decoded && decoded.binary).toBe(bytes);
  });

  it('refuses invalid data with 400 and still wipes it', () => {
    const bytes = Buffer.from('{', 'utf8');
    expect(errorCode(() => decodeData(bytes, 'json'), InboundRefusal)).toBe('data.json');
    expect(bytes.every((byte) => byte === 0)).toBe(true);
    const text = Buffer.from([0xff]);
    expect(errorCode(() => decodeData(text, 'text'), InboundRefusal)).toBe('data.utf8');
  });
});
