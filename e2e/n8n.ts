/**
 * One n8n instance of the pinned image for the smoke test: a named volume
 * as its data folder, the packed package mounted read-only where n8n's
 * loader finds community packages (~/.n8n/nodes/node_modules), the test
 * CA trusted through NODE_EXTRA_CA_CERTS, execution saving off, env access
 * blocked in nodes. Credentials and workflows are imported, and the
 * workflows published (activated), by the n8n CLI before start (after a
 * first start that creates n8n 3.x's data encryption key; see prepare).
 */
import { randomBytes } from 'node:crypto';
import { request } from 'node:http';

import { docker, dockerOk } from './docker';

const HOME = '/home/node/.n8n';
const PACKAGE_MOUNT = `${HOME}/nodes/node_modules/@konsulin/n8n-nodes-konsulin`;
const N8N_PORT = '5678/tcp';

/** Where the instance finds what the run generated. */
export interface N8nOptions {
  readonly image: string;
  /** Names the volume and labels every container (cleanup finds them by it). */
  readonly runId: string;
  /** The extracted package (read-only mount). */
  readonly packageDir: string;
  /** Holds cert.pem, the test CA (read-only mount). */
  readonly caDir: string;
  /** Holds workflows/ and, briefly, credentials.json (read-only mount). */
  readonly filesDir: string;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** The HTTP status of a GET, or 0 when the request fails. */
function statusOf(url: string): Promise<number> {
  return new Promise((resolve) => {
    const client = request(url, { timeout: 5000 }, (response) => {
      response.resume();
      resolve(response.statusCode ?? 0);
    });
    client.on('timeout', () => client.destroy());
    client.on('error', () => {
      resolve(0);
    });
    client.end();
  });
}

/** The smoke test's n8n; see the module comment. */
export class N8nInstance {
  readonly #options: N8nOptions;
  readonly #secrets = { N8N_ENCRYPTION_KEY: randomBytes(24).toString('hex') };
  readonly #container: string;
  #baseUrl = '';

  constructor(options: N8nOptions) {
    this.#options = options;
    this.#container = `${options.runId}-n8n`;
  }

  /** `http://127.0.0.1:<port>` once started. */
  get baseUrl(): string {
    return this.#baseUrl;
  }

  /** The options every container of the run shares. */
  #common(): string[] {
    const { runId, packageDir, caDir, filesDir } = this.#options;
    return [
      ...['--label', `konsulin-e2e=${runId}`],
      ...['-v', `${runId}:${HOME}`],
      ...['-v', `${packageDir}:${PACKAGE_MOUNT}:ro`],
      ...['-v', `${caDir}:/e2e/ca:ro`],
      ...['-v', `${filesDir}:/e2e/files:ro`],
      ...['--add-host', 'gateway.example.com:host-gateway'],
      ...['-e', 'N8N_ENCRYPTION_KEY'],
      ...['-e', 'NODE_EXTRA_CA_CERTS=/e2e/ca/cert.pem'],
      ...['-e', 'N8N_BLOCK_ENV_ACCESS_IN_NODE=true'],
      ...['-e', 'EXECUTIONS_DATA_SAVE_ON_SUCCESS=none'],
      ...['-e', 'EXECUTIONS_DATA_SAVE_ON_ERROR=none'],
      ...['-e', 'EXECUTIONS_DATA_SAVE_MANUAL_EXECUTIONS=false'],
      // IPv4: the default '::' fails where Docker runs without IPv6.
      ...['-e', 'N8N_LISTEN_ADDRESS=0.0.0.0'],
      ...['-e', 'N8N_LOG_FORMAT=json'],
      ...['-e', 'N8N_DIAGNOSTICS_ENABLED=false'],
      ...['-e', 'N8N_VERSION_NOTIFICATIONS_ENABLED=false'],
      ...['-e', 'N8N_PERSONALIZATION_ENABLED=false'],
    ];
  }

  /** Runs a shell script in a one-off container on the instance's volume. */
  #script(script: string, args: readonly string[]): string {
    const command = ['run', '--rm', ...this.#common(), '--entrypoint', 'sh', this.#options.image];
    return dockerOk([...command, '-c', script, 'sh', ...args], this.#secrets);
  }

  /**
   * Creates the volume with the package's mount point owned by n8n's user
   * (docker would create it as root), then imports the files folder's
   * credentials.json and every workflow under its workflows/, and
   * publishes (activates) each of `workflowIds`: a single main instance
   * activates imported workflows only through `publish:workflow`, which
   * needs their credentials to exist.
   *
   * n8n 3.x encrypts credentials with a data encryption key that the
   * server creates in its database on first start (key rotation is on by
   * default; N8N_ENCRYPTION_KEY only protects that key). The CLI does not
   * create it, so on a fresh volume import:credentials fails with "No
   * active encryption key found": n8n is started once, inside the same
   * one-off container, until ready, then stopped before the imports.
   */
  prepare(workflowIds: readonly string[]): void {
    const { runId, image } = this.#options;
    dockerOk(['volume', 'create', '--label', `konsulin-e2e=${runId}`, runId]);
    const mkdir = ['run', '--rm', '--label', `konsulin-e2e=${runId}`, '-v', `${runId}:${HOME}`];
    dockerOk([...mkdir, '--entrypoint', 'mkdir', image, '-p', PACKAGE_MOUNT]);
    this.#script(
      [
        'set -e',
        'n8n start >/tmp/bootstrap.log 2>&1 &',
        'pid=$!',
        'tries=0',
        'until wget -q -O /dev/null http://127.0.0.1:5678/healthz/readiness; do',
        '  if ! kill -0 "$pid" 2>/dev/null || [ "$tries" -ge 180 ]; then',
        '    echo "n8n did not become ready on first start; its last log lines:" >&2',
        '    tail -n 25 /tmp/bootstrap.log >&2',
        '    exit 1',
        '  fi',
        '  tries=$((tries + 1))',
        '  sleep 1',
        'done',
        'kill "$pid"',
        'wait "$pid" || true',
        'n8n import:credentials --input=/e2e/files/credentials.json',
        'n8n import:workflow --separate --input=/e2e/files/workflows',
        'for id in "$@"; do n8n publish:workflow --id="$id"; done',
      ].join('\n'),
      workflowIds,
    );
  }

  /** Starts n8n on a free loopback port and waits until it is ready. */
  async start(timeoutMs = 180_000): Promise<void> {
    const { image } = this.#options;
    const publish = ['-p', `127.0.0.1::${N8N_PORT.split('/')[0] ?? ''}`];
    const run = ['run', '-d', '--name', this.#container, ...publish, ...this.#common(), image];
    dockerOk(run, this.#secrets);
    const binding = dockerOk(['port', this.#container, N8N_PORT]).split('\n')[0] ?? '';
    this.#baseUrl = `http://${binding}`;
    const deadline = Date.now() + timeoutMs;
    while ((await statusOf(`${this.#baseUrl}/healthz/readiness`)) !== 200) {
      if (Date.now() > deadline || !this.running()) {
        const tail = this.logs().trim().split('\n').slice(-25).join('\n');
        throw new Error(`n8n did not become ready; its last log lines:\n${tail}`);
      }
      await sleep(1000);
    }
  }

  /** The address `host-gateway` stands for in the containers (the bridge gateway). */
  hostGatewayAddress(): string {
    const format = '{{range .IPAM.Config}}{{.Gateway}} {{end}}';
    const gateways = dockerOk(['network', 'inspect', 'bridge', '--format', format]).split(/\s+/);
    const ipv4 = gateways.find((address) => /^\d+\.\d+\.\d+\.\d+$/.test(address));
    if (ipv4 === undefined) throw new Error('the Docker bridge has no IPv4 gateway');
    return ipv4;
  }

  /** Whether the n8n container is still running. */
  running(): boolean {
    const state = docker(['inspect', '--format', '{{.State.Running}}', this.#container]);
    return state.status === 0 && state.stdout.trim() === 'true';
  }

  /** Everything n8n logged (stdout and stderr). */
  logs(): string {
    const result = docker(['logs', this.#container]);
    return `${result.stdout}\n${result.stderr}`;
  }

  /** Removes the container (the volume goes with the run's cleanup). */
  stop(): void {
    docker(['rm', '-f', this.#container]);
  }
}
