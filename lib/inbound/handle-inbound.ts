/**
 * The trigger pipeline (decision record "Trigger" and "Inbound status
 * map"), pure: no n8n types, no I/O beyond the injected dependencies. The
 * first failed step ends the request; nothing is emitted unless every
 * step passed. handleInbound never throws: any unexpected error is a 500.
 */
import { attempt } from '../errors';
import { isX25519Key } from '../jwe/agreement';
import { verifyGatewayToken } from '../tokens/verify';
import type { GatewayTokenClaims } from '../tokens/verify';
import { readInboundConfig } from './config';
import { handleEvent } from './event';
import { handleInvocation } from './invocation';
import type { InboundSettings } from './config';
import { rejection } from './outcome';
import { InboundRefusal, captureAsync, refuse, tokenRefusal } from './refusal';
import { bearerToken, checkReceivedAt, checkRequest, checkWebhookIdHeader } from './request-checks';
import type { InboundConfig, InboundDeps, InboundOutcome, InboundRequest } from './types';

/** What the pipeline learned that a refusal may report: the verified webhook id. */
interface Trace {
  webhookId: string | undefined;
}

/** Step 0 and the configuration: execution saving off, valid settings and key. */
function checkSetup(config: InboundConfig, deps: InboundDeps): InboundSettings {
  const { executionSavingDisabled } = config as { executionSavingDisabled?: unknown };
  if (executionSavingDisabled !== true) refuse(500, 'executions.saving_enabled');
  const settings = readInboundConfig(config);
  const keyUsable = attempt(() => isX25519Key(deps.encPrivateKey, 'private')) === true;
  if (settings === undefined || !keyUsable) refuse(500, 'config.invalid');
  return settings;
}

/** Step 3: the token of the configured kind, over the exact body bytes. */
async function verifyToken(
  token: string,
  body: Buffer,
  settings: InboundSettings,
  deps: InboundDeps,
): Promise<GatewayTokenClaims> {
  const result = await captureAsync(
    verifyGatewayToken({
      token,
      typ: settings.kind === 'event' ? 'ks-event+jwt' : 'ks-delivery+jwt',
      self: settings.partyId,
      body,
      resolveKey: deps.resolveGatewayKey,
      now: Math.floor(deps.now() / 1000),
    }),
  );
  if (!result.ok) throw tokenRefusal(result.error);
  return result.value;
}

async function run(
  request: InboundRequest,
  config: InboundConfig,
  deps: InboundDeps,
  trace: Trace,
): Promise<InboundOutcome> {
  const settings = checkSetup(config, deps);
  checkReceivedAt(request.receivedAt);
  const body = checkRequest(request);
  const token = bearerToken(request.headers);
  const claims = await verifyToken(token, body, settings, deps);
  trace.webhookId = claims.webhookId;
  checkWebhookIdHeader(request.headers, claims.webhookId);
  if (settings.kind === 'event') return handleEvent({ body, claims, settings, deps });
  return await handleInvocation({ body, claims, receivedAt: request.receivedAt, settings, deps });
}

/**
 * Runs the trigger pipeline on one request. Steps, first failure wins:
 * execution saving disabled (else 500) and a valid configuration (500);
 * POST `application/json` with no Content-Encoding and at most 1 MiB
 * (400, 413); a bearer token (401); the token verified as the configured
 * kind over the exact body (401, or 503 when gateway keys are
 * unavailable); a `Webhook-Id` header, if any, equal to the claim (401).
 * Refusals carry a constant body and a reason code, plus the webhook id
 * once the token has verified.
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
  const trace: Trace = { webhookId: undefined };
  const result = await captureAsync(run(request, config, deps, trace));
  if (result.ok) return result.value;
  const { error } = result;
  return error instanceof InboundRefusal
    ? rejection(error.status, error.code, trace.webhookId)
    : rejection(500, 'internal.unexpected', trace.webhookId);
}
