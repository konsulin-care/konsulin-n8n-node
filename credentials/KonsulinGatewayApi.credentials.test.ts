import { existsSync } from 'node:fs';
import { join } from 'node:path';

import type { INodeProperties } from 'n8n-workflow';
import { describe, expect, it } from 'vitest';

import { credentialDataOf } from '../test/helpers/credential';
import { createTestParty } from '../test/mock-gateway/test-party';
import { KonsulinGatewayApi } from './KonsulinGatewayApi.credentials';

const credential = new KonsulinGatewayApi();

function property(name: string): INodeProperties {
  const found = credential.properties.find((candidate) => candidate.name === name);
  if (found === undefined) throw new Error(`no property ${name}`);
  return found;
}

describe('Konsulin Gateway API credential', () => {
  it('is named konsulinGatewayApi and documented in the repository', () => {
    expect(credential.name).toBe('konsulinGatewayApi');
    expect(credential.displayName).toBe('Konsulin Gateway API');
    expect(credential.documentationUrl).toBe(
      'https://github.com/konsulin-care/konsulin-n8n-node#readme',
    );
  });

  it('has light and dark icons that exist', () => {
    expect(credential.icon).toEqual({
      light: 'file:../nodes/KonsulinTrigger/konsulin.svg',
      dark: 'file:../nodes/KonsulinTrigger/konsulin.dark.svg',
    });
    const icons = credential.icon as { light: string; dark: string };
    for (const icon of [icons.light, icons.dark]) {
      expect(existsSync(join(__dirname, icon.replace('file:', '')))).toBe(true);
    }
  });

  it('has no authenticate block, so generic HTTP nodes cannot use it', () => {
    const members = credential as unknown as Record<string, unknown>;
    for (const member of ['authenticate', 'genericAuth', 'extends', 'httpRequestNode']) {
      expect(members[member], member).toBeUndefined();
    }
  });

  it('is tested by the nodes (testedBy), not by a declarative request', () => {
    expect((credential as unknown as Record<string, unknown>)['test']).toBeUndefined();
  });

  it('holds exactly the fields the credential parser reads, in form order', () => {
    expect(credential.properties.map((field) => field.name)).toEqual(
      Object.keys(credentialDataOf(createTestParty('pty-test-provider'))),
    );
  });

  it('asks for an https gateway origin and our party ID', () => {
    expect(property('gatewayUrl')).toMatchObject({
      type: 'string',
      required: true,
      default: '',
      placeholder: 'https://gateway.example.com',
    });
    expect(property('partyId')).toMatchObject({ type: 'string', required: true, default: '' });
  });

  it('offers EdDSA (default) and ES256 signing', () => {
    const field = property('signingAlgorithm');
    expect(field).toMatchObject({ type: 'options', default: 'EdDSA', required: true });
    expect(field.options?.map((option) => (option as { value: string }).value)).toEqual([
      'EdDSA',
      'ES256',
    ]);
  });

  it.each([['signingPrivateKey'], ['encryptionPrivateKey']])(
    'masks %s as a required multi-line secret',
    (name) => {
      expect(property(name)).toMatchObject({
        type: 'string',
        required: true,
        default: '',
        typeOptions: { password: true, rows: 4 },
      });
    },
  );

  it('keeps the kid and the TLS pins optional', () => {
    for (const name of ['kid', 'tlsSpkiPins']) {
      const field = property(name);
      expect(field.default, name).toBe('');
      expect(field.required, name).toBeFalsy();
    }
  });
});
