/**
 * Fault injection for the mock gateway: per route, a queue of faults that
 * the next matching requests consume in order before normal behaviour
 * resumes.
 */
import { lowerCaseHeaders } from './http';
import type { MockRequest, MockResponse } from './http';

/** Which requests a rule applies to; an absent member matches anything. */
export interface RouteMatcher {
  readonly method?: string;
  /** Exact path, or a pattern tested against the path. */
  readonly path?: string | RegExp;
}

/** An injected answer: the status, headers and body (bytes, text, or a JSON value). */
export interface StatusFault {
  readonly status: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: unknown;
}

/**
 * One fault: an injected answer; a network failure before the gateway saw
 * the request; a lost response after it handled the request; a timeout;
 * or a delay before normal handling (a timeout when it reaches the
 * request's timeout).
 */
export type Fault =
  | StatusFault
  | { readonly networkError: true }
  | { readonly dropResponse: true }
  | { readonly timeout: true }
  | { readonly delayMs: number };

interface Rule {
  readonly matcher: RouteMatcher;
  readonly faults: Fault[];
}

/** An injected answer carrying the gateway error envelope with `code`. */
export function gatewayErrorFault(status: number, code: string): StatusFault {
  return {
    status,
    body: { error: { code, message: 'injected fault', request_id: 'req-injected' } },
  };
}

/** The response of an injected answer. */
export function faultResponse(fault: StatusFault): MockResponse {
  const { body } = fault;
  const headers = lowerCaseHeaders(fault.headers ?? {});
  if (body === undefined) return { status: fault.status, headers, body: Buffer.alloc(0) };
  if (Buffer.isBuffer(body)) return { status: fault.status, headers, body };
  if (typeof body === 'string') {
    return { status: fault.status, headers, body: Buffer.from(body, 'utf8') };
  }
  return {
    status: fault.status,
    headers: { 'content-type': 'application/json', ...headers },
    body: Buffer.from(JSON.stringify(body), 'utf8'),
  };
}

function matches(matcher: RouteMatcher, request: MockRequest): boolean {
  const { method, path } = matcher;
  if (method !== undefined && method !== request.method) return false;
  if (path === undefined) return true;
  return typeof path === 'string' ? path === request.path : path.test(request.path);
}

/** The injected rules, in insertion order. */
export class FaultQueue {
  readonly #rules: Rule[] = [];

  /** Adds a rule whose faults the next matching requests consume in order. */
  inject(matcher: RouteMatcher, faults: readonly Fault[]): void {
    this.#rules.push({ matcher, faults: [...faults] });
  }

  /** The next fault for this request: from the first matching rule that has one left. */
  take(request: MockRequest): Fault | undefined {
    const rule = this.#rules.find(
      (candidate) => candidate.faults.length > 0 && matches(candidate.matcher, request),
    );
    return rule?.faults.shift();
  }

  /** How many injected faults are still queued. */
  pending(): number {
    return this.#rules.reduce((sum, rule) => sum + rule.faults.length, 0);
  }
}
