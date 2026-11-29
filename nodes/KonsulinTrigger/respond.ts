/**
 * The HTTP side of the trigger: reading the request n8n received (its
 * exact bytes, never the parsed body) and writing an answer straight to
 * the response, so n8n adds nothing to it. A delivery is settled from
 * the response's own events: `finish` reports the status finally sent,
 * a `close` before `finish` reports the response as lost.
 */
import { headerValue } from '../../lib/inbound/request-checks';
import type { InboundHeaders, InboundRequest } from '../../lib/inbound/types';
import type { SettleOutcome } from '../../lib/replay/replay-state';

/** The parts of an express (Node) response the trigger uses. */
export interface ResponseLike {
  statusCode: number;
  readonly headersSent: boolean;
  readonly writableFinished: boolean;
  setHeader(name: string, value: string): unknown;
  end(body: Buffer): unknown;
  once(event: 'finish' | 'close', listener: () => void): unknown;
}

/** An answer to write: status, content type and a constant text body. */
export interface Answer {
  readonly status: number;
  readonly contentType: string;
  readonly body: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** True when `value` has the response methods the trigger calls. */
export function isResponseLike(value: unknown): value is ResponseLike {
  return (
    isRecord(value) &&
    typeof value['setHeader'] === 'function' &&
    typeof value['end'] === 'function' &&
    typeof value['once'] === 'function'
  );
}

/**
 * Writes `answer` as is: the status, exactly this Content-Type, and the
 * body bytes. Does nothing when the headers were already sent.
 */
export function writeAnswer(res: ResponseLike, answer: Answer): void {
  if (res.headersSent) return;
  res.statusCode = answer.status;
  res.setHeader('content-type', answer.contentType);
  res.end(Buffer.from(answer.body, 'utf8'));
}

/** Settles a delivery once its outcome is known (see {@link watchResponse}). */
export interface ResponseWatch {
  /** Hands over the delivery's settle; an event seen before is reported at once. */
  readonly bind: (settle: (outcome: SettleOutcome) => void) => void;
  /** True once the connection closed before a response completed. */
  readonly abandoned: () => boolean;
}

/**
 * Watches the response from the moment the request arrives: `finish`
 * reports the status finally sent, a `close` before `finish` reports
 * `aborted`. The first event is kept until the delivery's settle is
 * bound, so a client that disconnects while the pipeline still runs
 * releases the delivery too. The settle keeps only the first report and
 * never throws.
 */
export function watchResponse(res: ResponseLike): ResponseWatch {
  let seen: SettleOutcome | undefined;
  let settle: ((outcome: SettleOutcome) => void) | undefined;
  const report = (outcome: SettleOutcome): void => {
    seen ??= outcome;
    settle?.(outcome);
  };
  res.once('finish', () => {
    report(res.statusCode);
  });
  res.once('close', () => {
    if (!res.writableFinished) report('aborted');
  });
  return {
    bind: (bound) => {
      settle = bound;
      if (seen !== undefined) bound(seen);
    },
    abandoned: () => seen === 'aborted',
  };
}

/**
 * The inbound request from n8n's express request: method, lower-case
 * headers and the exact raw bytes. When n8n has not read the body yet it
 * is read now, unless a Content-Encoding is set (that request is refused
 * without its body). The parsed `body` is never used.
 *
 * @param receivedAt - when the request arrived, in Unix milliseconds
 */
export async function readInboundRequest(
  request: unknown,
  receivedAt: number,
): Promise<InboundRequest> {
  const req = isRecord(request) ? request : {};
  const headers: InboundHeaders = isRecord(req['headers'])
    ? (req['headers'] as InboundHeaders)
    : {};
  const readRawBody = req['readRawBody'];
  const encoded = headerValue(headers, 'content-encoding') !== undefined;
  if (!Buffer.isBuffer(req['rawBody']) && !encoded && typeof readRawBody === 'function') {
    // A body that cannot be read is left missing (refused with 400).
    await Promise.resolve()
      .then(() => (readRawBody as () => unknown).call(request))
      .catch(() => undefined);
  }
  const rawBody = req['rawBody'];
  return {
    method: typeof req['method'] === 'string' ? req['method'] : '',
    headers,
    rawBody: Buffer.isBuffer(rawBody) ? rawBody : undefined,
    receivedAt,
  };
}
