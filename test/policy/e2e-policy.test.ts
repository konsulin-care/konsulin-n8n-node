import { describe, expect, it } from 'vitest';

import { readRepoFile, repoFileExists } from '../helpers/repo';

const IMAGE_PIN = /^n8nio\/n8n:(\d+)\.(\d+)\.(\d+)@sha256:[0-9a-f]{64}$/;

describe('e2e/n8n-image.txt', () => {
  it('pins the official n8n image by version and digest, at or above the supported floor', () => {
    expect(repoFileExists('e2e/n8n-image.txt')).toBe(true);
    const text = readRepoFile('e2e/n8n-image.txt');
    expect(text.endsWith('\n') && text.split('\n').length === 2).toBe(true);
    const match = IMAGE_PIN.exec(text.trim());
    expect(match, 'image@digest').not.toBeNull();
    const [major, minor] = [Number(match?.[1]), Number(match?.[2])];
    // Decision record: n8n >= 2.21 is supported.
    expect(major > 2 || (major === 2 && minor >= 21)).toBe(true);
  });
});

describe('e2e/run.sh', () => {
  const script = (): string => readRepoFile('e2e/run.sh');

  it('reads the image from the pin file only', () => {
    expect(script()).toContain('e2e/n8n-image.txt');
    expect(script()).not.toMatch(/n8nio\/n8n[:@]/);
  });

  it('removes its temp dir, containers and volume on every exit', () => {
    const text = script();
    expect(text).toContain('trap cleanup EXIT');
    expect(text).toContain('rm -rf "$WORK"');
    expect(text).toContain('docker rm -f');
    expect(text).toContain('docker volume rm -f "$RUN_ID"');
    expect(text).toMatch(/WORK=\$\(mktemp -d /);
  });

  it('extracts the tarball npm packs for the scoped package', () => {
    expect(script()).toContain('n8n-nodes-konsulin-*.tgz');
    expect(script()).toContain('konsulin-n8n-nodes-konsulin-*.tgz');
  });
});

describe('e2e driver', () => {
  const sources = (): string =>
    ['e2e/n8n.ts', 'e2e/main.ts', 'e2e/docker.ts', 'e2e/fixtures.ts']
      .map((path) => readRepoFile(path))
      .join('\n');

  it('publishes n8n on loopback only and never weakens the container', () => {
    const text = sources();
    expect(text).toContain("'-p', `127.0.0.1::");
    for (const forbidden of ['--privileged', '--network host', '--net=host', 'docker.sock']) {
      expect(text, forbidden).not.toContain(forbidden);
    }
  });

  it('keeps the n8n encryption key out of process arguments', () => {
    const text = readRepoFile('e2e/n8n.ts');
    expect(text).toContain("'-e', 'N8N_ENCRYPTION_KEY'");
    expect(text).not.toMatch(/N8N_ENCRYPTION_KEY=/);
  });

  it('mounts the package where n8n scans community packages', () => {
    const text = readRepoFile('e2e/n8n.ts');
    expect(text).toContain('nodes/node_modules/@konsulin/n8n-nodes-konsulin');
  });

  it('blocks env access in nodes and turns execution saving off', () => {
    const text = readRepoFile('e2e/n8n.ts');
    for (const setting of [
      'N8N_BLOCK_ENV_ACCESS_IN_NODE=true',
      'EXECUTIONS_DATA_SAVE_ON_SUCCESS=none',
      'EXECUTIONS_DATA_SAVE_ON_ERROR=none',
      'EXECUTIONS_DATA_SAVE_MANUAL_EXECUTIONS=false',
      'NODE_EXTRA_CA_CERTS=',
    ]) {
      expect(text, setting).toContain(setting);
    }
  });
});
