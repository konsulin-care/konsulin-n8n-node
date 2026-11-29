/**
 * The trigger pipeline (decision record "Trigger" and "Inbound status
 * map"), pure: no n8n types, no I/O beyond the injected dependencies. The
 * first failed step ends the request; nothing is emitted unless every
 * step passed. handleInbound never throws: any unexpected error is a 500.
 */
import { attempt } from '../errors';
import { isX25519Key } from '../jwe/agreement';
import { readInboundConfig } from './config';
import { rejection } from './outcome';
import { InboundRefusal, captureAsync, refuse } from './refusal';
import { bearerToken, checkReceivedAt, checkRequest } from './request-checks';
import type { InboundConfig, InboundDeps, InboundOutcome, InboundRequest } from './types';

/** Steps 0 to 2. */
// eslint-disable-next-line @typescript-eslint/require-await -- later steps await key resolution
async function run(
  request: InboundRequest,
  config: InboundConfig,
  deps: InboundDeps,
): Promise<InboundOutcome> {
  const { executionSavingDisabled } = config as { executionSavingDisabled?: unknown };
  if (executionSavingDisabled !== true) refuse(500, 'executions.saving_enabled');
  const settings = readInboundConfig(config);
  const keyUsable = attempt(() => isX25519Key(deps.encPrivateKey, 'private')) === true;
  if (settings === undefined || !keyUsable) refuse(500, 'config.invalid');
  checkReceivedAt(request.receivedAt);
  checkRequest(request);
  bearerToken(request.headers);
  return refuse(500, 'internal.unexpected');
}

/**
 * Runs the trigger pipeline on one request. Steps, first failure wins:
 * execution saving disabled (else 500) and a valid configuration (500);
 * POST `application/json` with no Content-Encoding and at most 1 MiB
 * (400, 413); a bearer token (401). Refusals carry a constant body and a
 * reason code, plus the webhook id once the token has verified.
 *
 * @param request - the request as received (raw bytes, lower-case headers)
 * @param config - the trigger configuration, validated here
 * @param deps - key resolver, replay state, rate limiter, key and clock
 */
export async function handleInbound(
  request: InboundRequest,
  config: InboundConfig,
  deps: InboundDeps,
): Promise<InboundOutcome> {
  const result = await captureAsync(run(request, config, deps));
  if (result.ok) return result.value;
  const { error } = result;
  return error instanceof InboundRefusal
    ? rejection(error.status, error.code)
    : rejection(500, 'internal.unexpected');
}
