import { generateKeyPairSync, randomBytes } from 'node:crypto';
import type { JsonWebKey } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { createTempRepo, runCheck } from '../../test/helpers/temp-repo';
import type { TempRepo } from '../../test/helpers/temp-repo';

const SLOW = 60_000;
const S = 'https';

function privatePem(): string {
  const pem = generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' });
  return typeof pem === 'string' ? pem : pem.toString('utf8');
}

/** A private X25519 JWK with members in a fixed order (Node 22.16 exports another). */
function privateJwk(): JsonWebKey {
  const jwk = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
  return { kty: jwk.kty ?? '', crv: jwk.crv ?? '', x: jwk.x ?? '', d: jwk.d ?? '' };
}

/** The base64 body line of a PEM block (what must never be printed). */
function pemBody(pem: string): string {
  return pem.split('\n')[1] ?? '';
}

describe('forbidden-content check program', () => {
  let repo: TempRepo;

  beforeEach(() => {
    repo = createTempRepo('forbidden-content');
    repo.write('.gitignore', '.env*\n.forbidden-local.txt\n');
    repo.write('README.md', 'See https://github.com/x/y and https://gateway.example.com/v1\n');
    repo.write('lib/a.ts', 'export const a = 1;\n');
    repo.write('test/mock.ts', 'const base = "http://127.0.0.1:8443";\n');
    repo.write('test/vectors/golden/testonly-party-private.key', privatePem());
  });
  afterEach(() => {
    repo.remove();
  });

  it(
    'passes a clean tree and ignores untracked, git-ignored files',
    () => {
      repo.commitAll('fixture');
      repo.write('.env', `TOKEN=${randomBytes(16).toString('hex')}\n`);

      const result = runCheck(['forbidden-content', '--scope', 'all'], repo.root);

      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stdout).toContain('forbidden-content: checked 5 file(s)');
    },
    SLOW,
  );

  const pem = privatePem();
  const jwk = privateJwk();
  const token = randomBytes(18).toString('hex');
  it.each([
    [
      'a non-allowlisted URL host',
      'lib/b.ts',
      `const u = '${S}://api.internal.test/v1';\n`,
      'lib/b.ts:1: url-host',
    ],
    ['a PEM private key', 'lib/k.ts', `// key\n${pem}`, 'lib/k.ts:2: private-key-block'],
    [
      'a private JWK',
      'config/jwk.json',
      JSON.stringify(jwk, null, 2),
      'config/jwk.json:5: private-jwk',
    ],
    [
      'a tracked env file',
      'deploy/.env.production',
      'A=1\n',
      'deploy/.env.production: forbidden-file',
    ],
    ['a key file', 'certs/server.pem', 'placeholder\n', 'certs/server.pem: forbidden-file'],
    [
      'an .npmrc token',
      '.npmrc',
      `//registry.npmjs.org/:_authToken=${token}\n`,
      '.npmrc:1: npmrc-credentials',
    ],
  ])(
    'fails a tree with %s and never prints the matched value',
    (_name, path, content, expected) => {
      repo.write(path, content);
      repo.git('add', '-A', '-f');
      repo.git('commit', '-q', '-m', 'fixture');

      const result = runCheck(['forbidden-content', '--scope', 'all'], repo.root);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`forbidden-content: ${expected}`);
      expect(result.stderr).toMatch(/forbidden-content: 1 finding\(s\)/);
      const output = result.stdout + result.stderr;
      for (const secret of [pemBody(pem), String(jwk.d), token, 'api.internal.test']) {
        expect(output).not.toContain(secret);
      }
    },
    SLOW,
  );

  it(
    'applies the git-ignored local denylist when present',
    () => {
      repo.write('docs/notes.md', 'talk to\nPartner-1234 tomorrow\n');
      repo.commitAll('fixture');
      repo.write('.forbidden-local.txt', '# local only\npartner-[0-9]{4}\n');

      const result = runCheck(['forbidden-content', '--scope', 'all'], repo.root);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('forbidden-content: docs/notes.md:2: denylist#2');
      expect(result.stderr).not.toContain('Partner-1234');
    },
    SLOW,
  );

  it(
    'reports an invalid denylist pattern by line number only',
    () => {
      repo.commitAll('fixture');
      repo.write('.forbidden-local.txt', 'secret-(unclosed\n');

      const result = runCheck(['forbidden-content', '--scope', 'all'], repo.root);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('.forbidden-local.txt line 1: invalid pattern');
      expect(result.stderr).not.toContain('secret-(');
    },
    SLOW,
  );

  it(
    'checks staged blobs only in staged scope',
    () => {
      repo.write('lib/old.ts', `const u = '${S}://legacy.internal.test';\n`);
      repo.commitAll('fixture');
      repo.write('lib/new.ts', `const u = '${S}://new.internal.test';\n`);
      repo.git('add', 'lib/new.ts');
      repo.write('lib/new.ts', 'export {};\n');

      const result = runCheck(['forbidden-content', '--scope', 'staged'], repo.root);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('forbidden-content: lib/new.ts:1: url-host');
      expect(result.stderr).not.toContain('lib/old.ts');
    },
    SLOW,
  );

  it(
    'rejects missing arguments with exit code 2',
    () => {
      expect(runCheck(['forbidden-content'], repo.root).status).toBe(2);
    },
    SLOW,
  );
});
