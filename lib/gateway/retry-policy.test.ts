import { describe, expect, it } from 'vitest';

import {
  MAX_ATTEMPTS,
  RETRY_DELAYS_MS,
  classifyStatus,
  isRetryableStatus,
  parseErrorCode,
  withRetries,
} from './retry-policy';

const bytes = (text: string): Buffer => Buffer.from(text, 'utf8');
const envelope = (code: unknown): Buffer =>
  bytes(JSON.stringify({ error: { code, message: 'neutral', request_id: 'req-1' } }));

describe('classifyStatus', () => {
  it.each([200, 201, 202, 204, 299])('%i is ok', (status) => {
    expect(classifyStatus(status)).toBe('ok');
  });

  it('402 is payment_required, never retried', () => {
    expect(classifyStatus(402)).toBe('payment_required');
  });

  it.each([429, 500, 502, 503, 504, 599])('%i is retried', (status) => {
    expect(classifyStatus(status)).toBe('retry');
  });

  it.each([400, 401, 403, 404, 409, 413, 422, 499])('%i is terminal', (status) => {
    expect(classifyStatus(status)).toBe('terminal');
  });

  it.each([100, 199, 301, 302, 304, 307, 308])(
    '%i is terminal (redirects are never followed)',
    (status) => {
      expect(classifyStatus(status)).toBe('terminal');
    },
  );

  it.each([0, 600, 99, 200.5, Number.NaN, -500])('a malformed status %s is terminal', (status) => {
    expect(classifyStatus(status)).toBe('terminal');
  });
});

describe('isRetryableStatus', () => {
  it('is true exactly for the retry class', () => {
    expect([429, 500, 503].map(isRetryableStatus)).toEqual([true, true, true]);
    expect([200, 402, 404, 302].map(isRetryableStatus)).toEqual([false, false, false, false]);
  });
});

describe('retry schedule', () => {
  it('makes at most three attempts with a growing backoff between them', () => {
    expect(MAX_ATTEMPTS).toBe(3);
    expect(RETRY_DELAYS_MS).toEqual([500, 1500]);
    expect(RETRY_DELAYS_MS).toHaveLength(MAX_ATTEMPTS - 1);
    expect(Object.isFrozen(RETRY_DELAYS_MS)).toBe(true);
  });
});

describe('parseErrorCode', () => {
  it('reads error.code from the gateway error envelope', () => {
    expect(parseErrorCode(envelope('GW-HOOK-007'))).toBe('GW-HOOK-007');
    expect(parseErrorCode(envelope('idempotency_in_progress'))).toBe('idempotency_in_progress');
  });

  it.each([
    ['an empty body', ''],
    ['plain text', 'Bad Gateway'],
    ['HTML', '<html><body>502</body></html>'],
    ['a JSON array', '[{"error":{"code":"GW-HOOK-007"}}]'],
    ['no error member', '{"code":"GW-HOOK-007"}'],
    ['a string error member', '{"error":"GW-HOOK-007"}'],
    ['an array error member', '{"error":["GW-HOOK-007"]}'],
    ['an inherited code', '{"error":{"__proto__":{"code":"GW-HOOK-007"}}}'],
  ])('is undefined for %s', (_label, text) => {
    expect(parseErrorCode(bytes(text))).toBeUndefined();
  });

  it.each([
    ['a number', 7],
    ['an empty string', ''],
    ['a string with spaces', 'GW HOOK'],
    ['a string with a line break', 'GW-HOOK-007\nX-Injected: 1'],
    ['a string over 64 characters', 'A'.repeat(65)],
    ['non-ASCII', 'GW-HÖÖK'],
  ])('is undefined when the code is %s', (_label, code) => {
    expect(parseErrorCode(envelope(code))).toBeUndefined();
  });

  it('accepts a 64-character code', () => {
    expect(parseErrorCode(envelope('A'.repeat(64)))).toBe('A'.repeat(64));
  });

  it('is undefined for invalid UTF-8', () => {
    expect(parseErrorCode(Buffer.from([0x7b, 0xff, 0x7d]))).toBeUndefined();
  });
});

describe('withRetries', () => {
  function recorder(): { sleep: (ms: number) => Promise<void>; slept: number[] } {
    const slept: number[] = [];
    return {
      slept,
      sleep: (ms) => {
        slept.push(ms);
        return Promise.resolve();
      },
    };
  }

  it('returns the first final answer without sleeping', async () => {
    const { sleep, slept } = recorder();
    const attempts: number[] = [];
    const result = await withRetries(sleep, (attempt) => {
      attempts.push(attempt);
      return Promise.resolve('done');
    });
    expect(result).toBe('done');
    expect(attempts).toEqual([1]);
    expect(slept).toEqual([]);
  });

  it('retries with 500 then 1500 ms between attempts, then gives up', async () => {
    const { sleep, slept } = recorder();
    const attempts: number[] = [];
    const result = await withRetries<string>(sleep, (attempt) => {
      attempts.push(attempt);
      return Promise.resolve(undefined);
    });
    expect(result).toBeUndefined();
    expect(attempts).toEqual([1, 2, 3]);
    expect(slept).toEqual([500, 1500]);
  });

  it('stops at the attempt that answers', async () => {
    const { sleep, slept } = recorder();
    const result = await withRetries(sleep, (attempt) =>
      Promise.resolve(attempt === 2 ? attempt : undefined),
    );
    expect(result).toBe(2);
    expect(slept).toEqual([500]);
  });

  it('lets a throw from an attempt end the loop', async () => {
    const { sleep } = recorder();
    const failure = new Error('terminal');
    const outcome = await withRetries(sleep, () => Promise.reject(failure)).catch(
      (error: unknown) => error,
    );
    expect(outcome).toBe(failure);
  });
});
