/**
 * Local authorization of a verified invocation (decision record pipeline
 * step 5). A valid gateway signature only says who sent it; this decides
 * whether we serve it: the configured service (C3: the claim is
 * required), the sender policy, then the per-sender rate limit.
 */
import { timingSafeEqualString } from '../encoding/compare';
import type { GatewayTokenClaims } from '../tokens/verify';
import type { InvocationSettings } from './config';
import { refuse } from './refusal';
import type { InboundDeps } from './types';

/** True when `sender` is in the list; every entry is compared, in constant time. */
function isListed(senders: readonly string[], sender: string): boolean {
  let listed = false;
  for (const candidate of senders) listed = timingSafeEqualString(candidate, sender) || listed;
  return listed;
}

/**
 * Authorizes an invocation and returns its service. In order: the
 * `service` claim is present and equals the configured service (403
 * `authz.service`); the sender (`sub`) passes the allowlist, unless any
 * sender is allowed (403 `authz.sender`); the sender is within its limit
 * for the service this minute (429 `authz.rate_limited`). A refused
 * request is never counted against the limit.
 */
export function authorizeInvocation(
  claims: GatewayTokenClaims,
  settings: InvocationSettings,
  deps: InboundDeps,
): string {
  const { service, sub } = claims;
  if (service === undefined || !timingSafeEqualString(service, settings.service)) {
    refuse(403, 'authz.service');
  }
  if (settings.senders !== undefined && !isListed(settings.senders, sub)) {
    refuse(403, 'authz.sender');
  }
  const key = JSON.stringify([service, sub]);
  if (!deps.rateLimiter.allow(key, settings.maxPerSenderPerMinute, deps.now())) {
    refuse(429, 'authz.rate_limited');
  }
  return service;
}
