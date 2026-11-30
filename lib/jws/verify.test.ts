import { generateKeyPairSync, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { readVectorJson, readVectorText, vectorString } from '../../test/helpers/vectors';
import { ownMember } from '../encoding/json';
import { parseJwks } from '../keys/jwks';
import { publicKeyFromJwk } from '../keys/jwk';
import { selectGatewaySigningKey } from '../keys/select';
import { parseCompactJws } from './compact';
import { ED25519_SIGNATURE_BYTES, verifyEd25519 } from './verify';

const rfc = readVectorJson('rfc/rfc8037-ed25519.json');
const rfcPublic = publicKeyFromJwk({
  crv: 'Ed25519',
  kty: 'OKP',
  x: vectorString(rfc, 'publicJwk', 'x'),
});
const rfcInput = Buffer.from(vectorString(rfc, 'jws', 'signingInput'), 'ascii');
const rfcSignature = Buffer.from(vectorString(rfc, 'jws', 'signatureHex'), 'hex');

/** Order L of the Ed25519 base point. */
const ED25519_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;

function littleEndian(value: bigint): Buffer {
  const bytes = Buffer.alloc(32);
  for (let i = 0; i < 32; i += 1) bytes[i] = Number((value >> BigInt(8 * i)) & 0xffn);
  return bytes;
}

describe('verifyEd25519', () => {
  it('verifies the RFC 8037 A.4 signature', () => {
    expect(ED25519_SIGNATURE_BYTES).toBe(64);
    expect(verifyEd25519(rfcInput, rfcSignature, rfcPublic)).toBe(true);
  });

  it('verifies the SDK ks-delivery token with the gateway JWKS key', () => {
    const parsed = parseCompactJws(
      vectorString(readVectorJson('sdk-v0.1.1/ks-delivery.json'), 'jwt'),
    );
    const jwks = parseJwks(readVectorText('sdk-v0.1.1/gateway-jwks.json'));
    const key = selectGatewaySigningKey(jwks, String(ownMember(parsed.header, 'kid')));
    expect(key).toBeDefined();
    expect(verifyEd25519(parsed.signingInput, parsed.signature, key ?? rfcPublic)).toBe(true);
  });

  it('rejects a flipped bit in the signature or the signing input', () => {
    for (const index of [0, 31, 32, 63]) {
      const flipped = Buffer.from(rfcSignature);
      flipped[index] = (flipped[index] ?? 0) ^ 0x01;
      expect(verifyEd25519(rfcInput, flipped, rfcPublic), String(index)).toBe(false);
    }
    const input = Buffer.from(rfcInput);
    input[input.length - 1] = (input[input.length - 1] ?? 0) ^ 0x01;
    expect(verifyEd25519(input, rfcSignature, rfcPublic)).toBe(false);
  });

  it('rejects a non-canonical S (S + L), refusing signature malleability', () => {
    const s = BigInt(`0x${Buffer.from(rfcSignature.subarray(32)).reverse().toString('hex')}`);
    const malleable = Buffer.concat([
      rfcSignature.subarray(0, 32),
      littleEndian(s + ED25519_ORDER),
    ]);
    expect(verifyEd25519(rfcInput, malleable, rfcPublic)).toBe(false);
  });

  it.each([0, 1, 63, 65, 128])('rejects a signature of %i bytes', (length) => {
    const signature = Buffer.concat([rfcSignature, rfcSignature]).subarray(0, length);
    expect(verifyEd25519(rfcInput, signature, rfcPublic)).toBe(false);
  });

  it('rejects another Ed25519 key', () => {
    expect(verifyEd25519(rfcInput, rfcSignature, generateKeyPairSync('ed25519').publicKey)).toBe(
      false,
    );
  });

  it('rejects a key that is not an Ed25519 public key', () => {
    const own = generateKeyPairSync('ed25519');
    const signature = sign(null, rfcInput, own.privateKey);
    expect(verifyEd25519(rfcInput, signature, own.publicKey)).toBe(true);
    expect(verifyEd25519(rfcInput, signature, own.privateKey)).toBe(false);
    for (const key of [
      generateKeyPairSync('x25519').publicKey,
      generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey,
    ]) {
      expect(verifyEd25519(rfcInput, signature, key)).toBe(false);
    }
  });
});
