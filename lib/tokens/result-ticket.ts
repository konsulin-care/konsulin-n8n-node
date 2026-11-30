/**
 * Local verification of the `result_ticket` an async invocation carries.
 * The gateway is the ticket's real verifier and consumes its jti; this
 * check only refuses, before any work starts, a ticket that could never
 * be accepted for this delivery.
 */
import { timingSafeEqualString } from '../encoding/compare';
import { TokenError } from './errors';
import { verifyGatewayToken } from './verify';
import type { GatewayKeyResolver, GatewayTokenClaims } from './verify';

/** Input of {@link verifyResultTicket}. */
export interface VerifyResultTicketInput {
  /** The compact `ks-result+jwt` from the invocation body. */
  readonly token: string;
  /** Our own party id: the ticket audience. */
  readonly self: string;
  /** The verified delivery token's webhook id. */
  readonly webhookId: string;
  /** The verified delivery token's sender (its `sub`). */
  readonly sender: string;
  readonly resolveKey: GatewayKeyResolver;
  /** Current time in Unix seconds. */
  readonly now: number;
}

/**
 * Verifies a result ticket as a gateway `ks-result+jwt` (every check of
 * `verifyGatewayToken`: purpose webhook-result, audience `self`, a
 * non-empty jti) and then requires, in constant time, its `webhook_id` to
 * equal the delivery's and its `sub` to equal the delivery's sender.
 *
 * @throws TokenError the first failed check; `token.webhook_id` or
 *   `token.sub` for a ticket of another delivery or sender
 */
export async function verifyResultTicket(
  input: VerifyResultTicketInput,
): Promise<GatewayTokenClaims> {
  const claims = await verifyGatewayToken({
    token: input.token,
    typ: 'ks-result+jwt',
    self: input.self,
    resolveKey: input.resolveKey,
    now: input.now,
  });
  if (!timingSafeEqualString(claims.webhookId, input.webhookId)) {
    throw new TokenError('token.webhook_id');
  }
  if (!timingSafeEqualString(claims.sub, input.sender)) throw new TokenError('token.sub');
  return claims;
}
