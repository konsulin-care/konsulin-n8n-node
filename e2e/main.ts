/**
 * Driver of the real-n8n smoke test (started by e2e/run.sh, which owns
 * the temp directory and removes it, the containers and the volume).
 *
 * 1. Generates a TLS certificate (openssl), both parties' keys and the
 *    workflows (the examples plus test-only ones), all in the temp dir.
 * 2. Reserves the mock gateway's port (the credential origin names it),
 *    imports the credentials and workflows and publishes the workflows
 *    with the n8n CLI, then starts the pinned n8n image with the packed
 *    package installed as a community package.
 * 3. Serves the mock gateway over HTTPS as gateway.example.com on the
 *    Docker bridge address (up once a container runs) and that port.
 * 4. Runs the named checks and reports each, then the total runtime.
 */
import { chmodSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

import { createMockGateway } from '../test/mock-gateway/mock-gateway';
import type { MockGateway } from '../test/mock-gateway/mock-gateway';
import type { MockHttpsServer } from '../test/mock-gateway/https-server';
import { registrationOf } from '../test/mock-gateway/test-party';
import type { Check, E2eContext } from './assert';
import { SLOW_CHECKS, INVOCATION_CHECKS } from './checks-invocations';
import { LOG_CHECKS, TLS_CHECKS } from './checks-security';
import { Caller, post } from './client';
import { GATEWAY_HOST, createParties, createTls, writeCredentials } from './fixtures';
import type { Tls } from './fixtures';
import { N8nInstance } from './n8n';
import { buildWorkflows } from './workflows';
import type { E2eWorkflow, WorkflowKey } from './workflows';

/** The driver's arguments (from e2e/run.sh). */
interface Args {
  readonly repo: string;
  readonly work: string;
  readonly image: string;
  readonly runId: string;
}

/** How one check ended. */
interface Outcome {
  readonly name: string;
  readonly ok: boolean;
  readonly ms: number;
  readonly message?: string;
}

function parseArgs(argv: readonly string[]): Args {
  const value = (flag: string): string => {
    const at = argv.indexOf(flag);
    const found = at === -1 ? undefined : argv[at + 1];
    if (found === undefined || found === '') throw new Error(`missing ${flag}`);
    return found;
  };
  return {
    repo: value('--repo'),
    work: value('--work'),
    image: value('--image'),
    runId: value('--run-id'),
  };
}

function say(line: string): void {
  process.stdout.write(`${line}\n`);
}

const seconds = (ms: number): string => `${(ms / 1000).toFixed(1)} s`;

/** Writes each workflow as `<files>/workflows/<id>.json`, readable by the container. */
function writeWorkflows(filesDir: string, workflows: Record<WorkflowKey, E2eWorkflow>): void {
  const dir = join(filesDir, 'workflows');
  mkdirSync(dir, { recursive: true, mode: 0o755 });
  chmodSync(filesDir, 0o755);
  chmodSync(dir, 0o755);
  for (const workflow of Object.values(workflows)) {
    const { id, name, nodes, connections, settings, active } = workflow;
    const file = { id, name, nodes, connections, settings, active };
    writeFileSync(join(dir, `${id}.json`), JSON.stringify(file), { mode: 0o644 });
  }
}

/** A port that is free now (the mock binds it once n8n runs). */
function reservePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => {
        resolve(port);
      });
    });
  });
}

/**
 * Serves the mock over HTTPS on `host`, the bridge address n8n reaches as
 * host-gateway; where that is not a local address (Docker Desktop), on
 * loopback, which Docker Desktop forwards host-gateway to.
 */
async function serveMock(
  mock: MockGateway,
  tls: Tls,
  host: string,
  port: number,
): Promise<MockHttpsServer> {
  const options = { cert: tls.certPem, key: tls.keyPem, urlHost: GATEWAY_HOST, port };
  return await mock.startHttpsServer({ ...options, listenHost: host }).catch((error: unknown) => {
    if ((error as { code?: unknown }).code !== 'EADDRNOTAVAIL') throw error;
    return mock.startHttpsServer({ ...options, listenHost: '127.0.0.1' });
  });
}

/** Waits until n8n serves every workflow's webhook (an unknown webhook is a 404). */
async function waitForWebhooks(urls: readonly string[], timeoutMs = 60_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  const probe = { body: Buffer.from('{}'), headers: { 'content-type': 'application/json' } };
  for (const url of urls) {
    while ((await post(url, probe).then((reply) => reply.status)) === 404) {
      if (Date.now() > deadline) throw new Error('n8n did not register every webhook');
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  }
}

async function runCheck(check: Check, context: E2eContext): Promise<Outcome> {
  const started = Date.now();
  const failure = await check.run(context).then(
    () => undefined,
    (error: unknown) => (error instanceof Error ? error.message : 'failed'),
  );
  const ms = Date.now() - started;
  const outcome = { name: check.name, ok: failure === undefined, ms };
  say(`  ${outcome.ok ? 'PASS' : 'FAIL'}  ${check.name} (${seconds(ms)})`);
  if (failure !== undefined) say(`        ${failure}`);
  return failure === undefined ? outcome : { ...outcome, message: failure };
}

/** Runs the slow checks alongside the others, then the log checks. */
async function runChecks(context: E2eContext): Promise<Outcome[]> {
  const slow = Promise.all(SLOW_CHECKS.map((check) => runCheck(check, context)));
  const outcomes: Outcome[] = [];
  for (const check of [...INVOCATION_CHECKS, ...TLS_CHECKS]) {
    outcomes.push(await runCheck(check, context));
  }
  outcomes.push(...(await slow));
  for (const check of LOG_CHECKS) outcomes.push(await runCheck(check, context));
  return outcomes;
}

async function main(): Promise<number> {
  const started = Date.now();
  const args = parseArgs(process.argv.slice(2));
  const filesDir = join(args.work, 'files');
  const caDir = join(args.work, 'ca');
  const tls = createTls(join(args.work, 'keys'), caDir);
  const parties = createParties();
  const workflows = buildWorkflows(args.repo);
  writeWorkflows(filesDir, workflows);
  const n8n = new N8nInstance({ ...args, packageDir: join(args.work, 'package'), caDir, filesDir });
  let server: MockHttpsServer | undefined;
  try {
    const port = await reservePort();
    const origin = `https://${GATEWAY_HOST}:${String(port)}`;
    const credentials = writeCredentials(filesDir, parties.provider, origin, tls.pin);
    say('e2e: importing the credentials and workflows, publishing the workflows');
    try {
      n8n.prepare(Object.values(workflows).map((workflow) => workflow.id));
    } finally {
      rmSync(credentials, { force: true });
    }
    say('e2e: starting n8n');
    await n8n.start();
    const mock = createMockGateway();
    mock.registerParty(registrationOf(parties.provider));
    mock.registerParty(registrationOf(parties.caller));
    server = await serveMock(mock, tls, n8n.hostGatewayAddress(), port);
    const url = (key: WorkflowKey): string =>
      `${n8n.baseUrl}/webhook/${workflows[key].webhookId}/konsulin`;
    await waitForWebhooks((Object.keys(workflows) as WorkflowKey[]).map(url));
    say(`e2e: n8n ready after ${seconds(Date.now() - started)}; running the checks`);
    const caller = new Caller(mock, parties.provider, parties.caller);
    const outcomes = await runChecks({ url, mock, caller, logs: () => n8n.logs() });
    const failed = outcomes.filter((outcome) => !outcome.ok);
    const total = seconds(Date.now() - started);
    say(
      `e2e: ${String(outcomes.length)} checks, ${String(outcomes.length - failed.length)} passed`,
    );
    say(`e2e: ${String(failed.length)} failed; total runtime ${total}`);
    return failed.length === 0 ? 0 : 1;
  } finally {
    await server?.close();
    n8n.stop();
  }
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    process.stderr.write(`e2e: ${error instanceof Error ? error.message : 'failed'}\n`);
    process.exitCode = 1;
  },
);
