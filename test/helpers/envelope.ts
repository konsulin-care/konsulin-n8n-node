/**
 * Test-only bound-envelope wrappers sealed with the independent JWE helper
 * (node:crypto only), so envelope tests can seal any wrapper, valid or not.
 */
import type { KeyObject } from 'node:crypto';

import { CALLER, NOW, SELF, SERVICE } from './gateway-tokens';
import { craftJwe } from './jwe';

type Members = Record<string, unknown>;

/** A 22-character base64url nonce (16 bytes), as a sender must generate. */
export const NONCE = 'bm9uY2Utbm9uY2Utbm9uYw';

/** The application payload of the default wrapper. */
export const PAYLOAD = Buffer.from('{"question":"ping"}', 'utf8');

/**
 * Wrapper members `{v, from, to, service, iat, nonce, data}` from CALLER to
 * SELF for SERVICE at NOW, with overrides; an undefined override removes
 * the member.
 */
export function wrapperMembers(overrides: Members = {}): Members {
  const members: Members = {
    v: 1,
    from: CALLER,
    to: SELF,
    service: SERVICE,
    iat: NOW,
    nonce: NONCE,
    data: PAYLOAD.toString('base64'),
    ...overrides,
  };
  for (const name of Object.keys(members)) {
    if (members[name] === undefined) Reflect.deleteProperty(members, name);
  }
  return members;
}

/** Seals wrapper members (or raw plaintext text) to `recipient` as a compact JWE. */
export function sealWrapper(recipient: KeyObject, wrapper: Members | string): string {
  const text = typeof wrapper === 'string' ? wrapper : JSON.stringify(wrapper);
  return craftJwe(recipient, { plaintext: Buffer.from(text, 'utf8'), header: { kid: 'enc-kid' } });
}

/** The expectations a delivery from CALLER to SELF for SERVICE yields. */
export const EXPECT = Object.freeze({ from: CALLER, to: SELF, service: SERVICE });
