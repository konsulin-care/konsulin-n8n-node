import { generateKeyPairSync, randomBytes } from 'node:crypto';
import type { webcrypto } from 'node:crypto';
type JsonWebKey = webcrypto.JsonWebKey;
import { describe, expect, it } from 'vitest';

import { CheckError } from './io.mts';
import {
  findForbiddenFile,
  findNpmrcCredentials,
  findPrivateKeyMaterial,
  findUrlHostViolations,
  formatFinding,
  parseDenylist,
  scanFile,
} from './forbidden-rules.mts';

// URLs on hosts outside the allowlist are assembled at runtime, so this file
// passes the very check it tests.
const S = 'https';

function rules(findings: { rule: string; line: number }[]): string[] {
  return findings.map(({ rule, line }) => `${String(line)}:${rule}`);
}

function text(value: string | Buffer): string {
  return typeof value === 'string' ? value : value.toString('utf8');
}

function privateEd25519Pem(): string {
  return text(generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }));
}

/**
 * A fresh X25519 private JWK with its members in a fixed order, so line
 * numbers in serialized fixtures hold on every Node (22.16 exports crv, d,
 * x, kty; 24 exports kty, crv, x, d).
 */
function privateJwk(): JsonWebKey {
  const jwk = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
  return { kty: jwk.kty ?? '', crv: jwk.crv ?? '', x: jwk.x ?? '', d: jwk.d ?? '' };
}

describe('URL host allowlist', () => {
  it('accepts the public allowlist, example domains and the .example TLD', () => {
    const text = [
      'see https://github.com/konsulin-care/konsulin-n8n-node and git+https://github.com/a/b.git',
      'docs: https://docs.n8n.io/x https://www.rfc-editor.org/rfc/rfc7638 https://nodejs.org/api',
      'https://gateway.example.com/v1 http://n8n.example.com:5678/webhook/x https://example.org',
      'https://user:pw@api.example.net/x https://gateway.example/ https://GITHUB.COM./x',
      '<svg xmlns="http://www.w3.org/2000/svg"/> and a bare https:// prefix',
      'npm: https://registry.npmjs.org/a/-/a-1.0.0.tgz https://www.npmjs.com/package/a',
      `templated ${S}://\${host}/v1 is not a literal host`,
    ].join('\n');
    expect(findUrlHostViolations('lib/a.ts', text)).toEqual([]);
  });

  it('flags any other host with its line, never lookalikes of allowed ones', () => {
    const text = [
      'ok https://github.com',
      `${S}://internal.corp.test/v1`,
      `${S}://evilexample.com/ and ${S}://example.com.evil.net/`,
      `${S}://10.0.0.7:8443/x`,
    ].join('\n');
    expect(rules(findUrlHostViolations('lib/a.ts', text))).toEqual([
      '2:url-host',
      '3:url-host',
      '3:url-host',
      '4:url-host',
    ]);
  });

  it('allows loopback hosts only inside test files', () => {
    const text = 'http://localhost:5678/webhook http://127.0.0.1:1/ https://[::1]:2/';
    expect(findUrlHostViolations('lib/a.ts', text)).toHaveLength(3);
    expect(findUrlHostViolations('README.md', text)).toHaveLength(3);
    for (const path of ['test/mock-gateway/server.ts', 'e2e/smoke.ts', 'scripts/x.test.ts']) {
      expect(findUrlHostViolations(path, text), path).toEqual([]);
    }
  });

  it('checks only the resolved URLs of the lockfile, which must be the npm registry', () => {
    const lock = [
      '{',
      '  "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",',
      `  "funding": { "url": "${S}://opencollective.test/a" },`,
      `  "resolved": "${S}://registry.internal.test/b/-/b-1.0.0.tgz",`,
      '  "resolved": "file:../c"',
      '}',
    ].join('\n');
    expect(rules(findUrlHostViolations('package-lock.json', lock))).toEqual([
      '4:url-host',
      '5:url-host',
    ]);
  });
});

describe('private key material', () => {
  it('flags PEM and OpenSSH private key blocks with the line they start on', () => {
    const openSsh = ['-----BEGIN', 'OPENSSH PRIVATE KEY-----'].join(' ');
    const text = `first line\n${privateEd25519Pem()}\n${openSsh}\nAAAA\n`;
    expect(rules(findPrivateKeyMaterial('lib/a.ts', text))).toEqual([
      '2:private-key-block',
      '6:private-key-block',
    ]);
  });

  it('ignores public keys', () => {
    const pub = generateKeyPairSync('ed25519').publicKey.export({ format: 'pem', type: 'spki' });
    expect(findPrivateKeyMaterial('lib/a.ts', text(pub))).toEqual([]);
  });

  it('flags a private JWK in JSON or as an object literal, but not public JWKs or code', () => {
    const jwk = privateJwk();
    const d = String(jwk.d);
    const pub = { ...jwk };
    delete pub.d;
    expect(rules(findPrivateKeyMaterial('a.json', JSON.stringify(jwk, null, 2)))).toEqual([
      '5:private-jwk',
    ]);
    const literal = `const key = {\n  kty: 'OKP',\n  crv: 'X25519',\n  d: '${d}',\n};\n`;
    expect(rules(findPrivateKeyMaterial('lib/a.ts', literal))).toEqual(['4:private-jwk']);
    expect(findPrivateKeyMaterial('a.json', JSON.stringify(pub))).toEqual([]);
    const code = "if (Object.hasOwn(jwk, 'd')) return jwk.kty === 'OKP' && jwk.d;\n";
    expect(findPrivateKeyMaterial('lib/a.ts', code)).toEqual([]);
    const apart = `{ "kty": "OKP" }\n{ "d": "${d}" }\n`;
    expect(findPrivateKeyMaterial('a.json', apart)).toEqual([]);
  });
});

describe('forbidden files', () => {
  it('flags env files, key files and the local denylist anywhere', () => {
    for (const path of [
      '.env',
      'config/.env.local',
      'certs/server.pem',
      'a.key',
      'b.p12',
      'c.pfx',
      'id_ed25519',
      'home/id_rsa.pub',
      '.forbidden-local.txt',
      '.gitleaksignore',
      'test/vectors/.env',
    ]) {
      expect(rules(findForbiddenFile(path)), path).toEqual(['0:forbidden-file']);
    }
  });

  it('allows key files under test/vectors and lookalike names', () => {
    for (const path of [
      'test/vectors/golden/testonly-party-private.key',
      'test/vectors/rfc/a.pem',
      '.envrc',
      'docs/key.md',
      'lib/keys/parse-key.ts',
      'ided.ts',
    ]) {
      expect(findForbiddenFile(path), path).toEqual([]);
    }
  });
});

describe('.npmrc credentials', () => {
  it('flags auth settings in any .npmrc', () => {
    const fake = randomBytes(18).toString('hex');
    const text = [
      'ignore-scripts=true',
      `//registry.npmjs.org/:_authToken=${fake}`,
      `_auth=${fake}`,
      `_password=${fake}`,
      `//npm.pkg.example.com/:_password=${fake}`,
    ].join('\n');
    expect(rules(findNpmrcCredentials('sub/.npmrc', text))).toEqual([
      '2:npmrc-credentials',
      '3:npmrc-credentials',
      '4:npmrc-credentials',
      '5:npmrc-credentials',
    ]);
    expect(findNpmrcCredentials('.npmrc', 'ignore-scripts=true\nsave-exact=true\n')).toEqual([]);
    expect(findNpmrcCredentials('notes.md', `_authToken=${fake}`)).toEqual([]);
  });
});

describe('local denylist', () => {
  it('compiles one case-insensitive pattern per line, skipping blanks and comments', () => {
    const patterns = parseDenylist('# real ids\n\npartner-[0-9]+\n  internal\\.corp  \n');
    expect(patterns.map(({ line }) => line)).toEqual([3, 4]);
    expect(patterns[0]?.pattern.test('PARTNER-42')).toBe(true);
  });

  it('rejects an invalid pattern by line number without echoing it', () => {
    expect(() => parseDenylist('ok\nsecret-(unclosed\n')).toThrow(CheckError);
    expect(() => parseDenylist('ok\nsecret-(unclosed\n')).toThrow(/line 2: invalid pattern$/);
  });
});

describe('scanFile', () => {
  const denylist = parseDenylist('partner-[0-9]+\n');

  it('applies every rule and the denylist to content and path', () => {
    const content = Buffer.from(`one\nwith Partner-42\n${S}://internal.test\n`);
    const findings = scanFile('docs/partner-7.md', content, denylist);
    expect(findings.map((finding) => formatFinding(finding))).toEqual([
      'docs/partner-7.md: denylist#1',
      'docs/partner-7.md:2: denylist#1',
      'docs/partner-7.md:3: url-host',
    ]);
  });

  it('skips private key rules under test/vectors but keeps the others', () => {
    const content = Buffer.from(`${privateEd25519Pem()}${S}://internal.test\n`);
    expect(rules(scanFile('test/vectors/a.txt', content, []))).toEqual(['4:url-host']);
  });

  it('checks only the name of binary or unreadable files', () => {
    const binary = Buffer.concat([Buffer.from([0]), Buffer.from(`${S}://internal.test`)]);
    expect(scanFile('lib/icon.png', binary, denylist)).toEqual([]);
    expect(rules(scanFile('server.pem', undefined, denylist))).toEqual(['0:forbidden-file']);
  });
});
