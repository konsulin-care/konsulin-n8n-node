/**
 * How n8n 2.49 answers a webhook request in a workflow-level run, for the
 * harness in runner.ts: a node's `sendResponse` with a Buffer body (first
 * answer wins), n8n's own 500 for a deferred request nobody answered, and
 * the snapshot a test asserts on.
 */
import type { IExecuteResponsePromiseData, IN8nHttpFullResponse } from 'n8n-workflow';
import type { INodeExecutionData } from 'n8n-workflow';

import type { FakeResponse } from '../helpers/trigger';

/** What one request to the workflow produced. */
export interface WorkflowRun {
  readonly status: number;
  readonly contentType: string | undefined;
  readonly headers: Readonly<Record<string, string>>;
  readonly text: string;
  /** Whether the trigger started the workflow. */
  readonly executed: boolean;
  /** The error that ended the workflow, if a node failed. */
  readonly error: unknown;
  /** The output item JSON of a node (empty when it did not run). */
  readonly output: (nodeName: string) => unknown[];
}

/** n8n 2.49 writing a node's Buffer answer: status, headers as given, the bytes; first wins. */
export function respondAsN8n(response: FakeResponse, answer: IExecuteResponsePromiseData): void {
  if (response.headersSent) return;
  const { statusCode, headers, body } = answer as IN8nHttpFullResponse;
  if (!Buffer.isBuffer(body)) throw new Error('the Konsulin nodes answer with Buffer bodies only');
  response.statusCode = statusCode;
  for (const [name, value] of Object.entries(headers)) response.setHeader(name, value as string);
  response.end(body);
  response.deliver();
}

/** n8n's own answer to a deferred request the workflow never answered. */
export function answerAsN8n(response: FakeResponse, error: unknown): void {
  if (error === undefined) {
    response.answer(500);
    return;
  }
  response.statusCode = 500;
  response.setHeader('content-type', 'application/json; charset=utf-8');
  response.end(Buffer.from('{"message":"Error in workflow"}', 'utf8'));
  response.deliver();
}

/** What a test sees of a request once the workflow ended. */
export function snapshot(
  response: FakeResponse,
  executed: boolean,
  error: unknown,
  outputs: ReadonlyMap<string, INodeExecutionData[]>,
): WorkflowRun {
  return {
    status: response.statusCode,
    contentType: response.headers['content-type'],
    headers: { ...response.headers },
    text: response.text,
    executed,
    error,
    output: (nodeName) => (outputs.get(nodeName) ?? []).map((item) => item.json),
  };
}
