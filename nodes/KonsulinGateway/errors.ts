/**
 * Errors of the Konsulin Gateway node. Every failure reaches n8n as a
 * NodeApiError when the gateway answered (with its HTTP status and
 * gateway error code), and as a NodeOperationError otherwise. Messages
 * are constant sentences and the description names the reason code; the
 * failing error is never attached, so nothing reaches the UI, the logs
 * or an error item but status facts: never a token, key, reply handle,
 * envelope or data.
 */
import { NodeApiError, NodeError, NodeOperationError } from 'n8n-workflow';
import type { IDataObject, INode } from 'n8n-workflow';

import { KonsulinError } from '../../lib/errors';
import {
  GatewayRequestError,
  GatewayUnavailableError,
  PaymentRequiredError,
} from '../../lib/gateway/errors';

/** Reason codes of {@link ActionError}. */
export type ActionErrorCode =
  | 'action.operation'
  | 'reply.deadline'
  | 'reply.respond_sync'
  | 'reply.already_answered'
  | 'reply.no_ticket'
  | 'reply.ticket_expiring'
  | 'reply.answered'
  | 'reply.quota_async'
  | 'result.source'
  | 'result.field'
  | 'result.json'
  | 'result.text'
  | 'result.quota'
  | 'request.method'
  | 'request.query'
  | 'request.body'
  | 'respond.status'
  | 'listing.name'
  | 'listing.description'
  | 'listing.endpoint_url'
  | 'listing.price'
  | 'listing.invocation'
  | 'listing.price_scope'
  | 'listing.metering'
  | 'listing.mode'
  | 'listing.billing'
  | 'listing.period'
  | 'listing.quota'
  | 'listing.state'
  | 'listing.retired'
  | 'listing.update_empty'
  | 'listing.response';

const ACTION_MESSAGES: Readonly<Record<ActionErrorCode, string>> = {
  'action.operation': 'The operation is not supported',
  'reply.deadline':
    'The sync reply deadline (13 seconds after arrival) has passed; nothing was sent',
  'reply.respond_sync': 'Respond answers async invocations only; answer sync ones with Send Result',
  'reply.already_answered':
    'The Konsulin Trigger already answered this invocation (Respond: Immediately); nothing was sent',
  'reply.no_ticket': 'This async invocation carries no result ticket, so no result can be sent',
  'reply.ticket_expiring': 'The result ticket expires in less than 60 seconds; nothing was sent',
  'reply.answered': 'This invocation was already answered in this run',
  'reply.quota_async': 'Quota Remaining applies to sync results only',
  'result.source': 'Result Source must be JSON Field, Text or Binary Property',
  'result.field': 'The JSON field holds no value on this item',
  'result.json': 'The JSON field value cannot be serialized as JSON',
  'result.text': 'Text must be a string',
  'result.quota': 'Quota Remaining must be 1 to 18 digits, or empty',
  'request.method': 'Method must be GET, POST, PUT, PATCH or DELETE',
  'request.query': 'Query parameters need a name and a text value',
  'request.body': 'JSON Body must be valid JSON',
  'respond.status': 'Status must be 200, 402, 429 or 503',
  'listing.name': 'Name must not be empty',
  'listing.description': 'Description must be text',
  'listing.endpoint_url':
    'Endpoint URL must be an absolute https URL without user info or fragment',
  'listing.price':
    'Price must be a whole number of at least 0 in minor units, without a currency symbol',
  'listing.invocation': 'Invocation must be commodity or webhook',
  'listing.price_scope': 'Price Scope must be party or user',
  'listing.metering': 'Metering must be gateway or provider',
  'listing.mode': 'Mode must be sync or async',
  'listing.billing': 'Billing must be one_time, per_use or subscription',
  'listing.period': 'Period must be month, quarter or year',
  'listing.quota': 'Quota must be a positive whole number, or empty, and requires gateway metering',
  'listing.state': 'State must be active, paused or retired',
  'listing.retired': 'The listing is retired and cannot be updated',
  'listing.update_empty': 'Set at least one field to update',
  'listing.response': 'The gateway answer holds no listing_id and state',
};

/** A refusal of the node itself, with a reason code and a constant message. */
export class ActionError extends KonsulinError {
  declare readonly code: ActionErrorCode;

  /** @param code - which node rule failed */
  constructor(code: ActionErrorCode) {
    super(code, ACTION_MESSAGES[code]);
  }
}

/**
 * The gateway refused a listing request with 400, 401, 403, 404, 409 or
 * 422. Like its parent it carries the status and gateway code only; the
 * node gives it a constant sentence per status (and per code for a
 * duplicate name).
 */
export class ListingRefusedError extends GatewayRequestError {}

/** The sentence for a refused listing. */
function listingMessage(error: ListingRefusedError): string {
  if (error.status === 400) {
    if (error.gatewayCode === 'GW-REQ-001') return 'The gateway refused the listing as invalid';
    return 'The gateway refused the listing as invalid; mode changes only while paused';
  }
  if (error.status === 401) {
    return "The gateway refused the party token; check the credential's signing key and Key ID";
  }
  if (error.status === 403) {
    return 'The gateway refused the listing request: this party is not active';
  }
  if (error.status === 404) return 'No listing with this ID belongs to this party';
  if (error.status === 422) {
    return 'This Idempotency Key was already used with a different request';
  }
  if (error.gatewayCode === 'GW-PAY-008') {
    return "A listing with this name already exists among this party's active listings";
  }
  return 'The same request is still in progress';
}

/** Sentences for lib reason codes that workflow builders meet most. */
const PHRASES: ReadonlyMap<string, string> = new Map([
  ['reply.invalid', 'The reply handle is not valid for this credential'],
  ['gateway.party_unknown', 'The gateway does not know the caller party'],
  ['gateway.enc_key', 'The caller does not publish exactly one X25519 encryption key'],
  [
    'gateway.party_keys_unavailable',
    "The caller's encryption key could not be fetched from the gateway",
  ],
  ['envelope.data_size', 'The result exceeds the size limit of 393 216 bytes'],
  ['jwe.kid', "The caller's encryption key has no key ID"],
]);

/** The status facts an error item carries. */
interface Facts {
  readonly reason: string;
  readonly status?: number;
  readonly gatewayCode?: string;
}

const FACTS = new WeakMap<NodeError, Facts>();

function sentence(text: string): string {
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}`;
}

/** The reason, plus the gateway code when there is one. */
function describe(facts: Facts): string {
  const code = facts.gatewayCode === undefined ? '' : `; gateway code ${facts.gatewayCode}`;
  return `Reason: ${facts.reason}${code}`;
}

/** A NodeApiError for a gateway answer (no request data, only the facts). */
function apiError(node: INode, message: string, facts: Facts, itemIndex: number): NodeApiError {
  const error = new NodeApiError(
    node,
    { ...facts },
    {
      message,
      description: describe(facts),
      ...(facts.status === undefined ? {} : { httpCode: String(facts.status) }),
      itemIndex,
    },
  );
  FACTS.set(error, facts);
  return error;
}

function operationError(
  node: INode,
  message: string,
  facts: Facts,
  itemIndex: number,
): NodeOperationError {
  const error = new NodeOperationError(node, message, { description: describe(facts), itemIndex });
  FACTS.set(error, facts);
  return error;
}

/** The facts of a gateway answer, without undefined members. */
function answerFacts(reason: string, status: number | undefined, code: string | undefined): Facts {
  return {
    reason,
    ...(status === undefined ? {} : { status }),
    ...(code === undefined ? {} : { gatewayCode: code }),
  };
}

/**
 * The n8n error to raise for a failure of item `itemIndex` (see the
 * module comment). n8n's own node errors pass through unchanged; an
 * error that is not a coded lib or node error is reported as unexpected,
 * without its message.
 */
export function toNodeError(node: INode, error: unknown, itemIndex: number): NodeError {
  if (error instanceof NodeError) return error;
  if (error instanceof PaymentRequiredError) {
    const facts = answerFacts(error.code, 402, error.gatewayCode);
    return apiError(node, 'The gateway answered 402 Payment Required', facts, itemIndex);
  }
  if (error instanceof GatewayRequestError) {
    const facts = answerFacts(error.code, error.status, error.gatewayCode);
    const message =
      error instanceof ListingRefusedError
        ? listingMessage(error)
        : `The gateway refused the request with status ${String(error.status)}`;
    return apiError(node, message, facts, itemIndex);
  }
  if (error instanceof GatewayUnavailableError) {
    const facts = answerFacts(error.code, error.lastStatus, undefined);
    const attempts = String(error.attempts);
    const message = `The gateway gave no final answer after ${attempts} attempts; the outcome is unknown`;
    return apiError(node, message, facts, itemIndex);
  }
  if (error instanceof KonsulinError) {
    const message = PHRASES.get(error.code) ?? sentence(error.message);
    return operationError(node, message, { reason: error.code }, itemIndex);
  }
  const unexpected = { reason: 'internal.unexpected' };
  return operationError(node, 'The operation failed unexpectedly', unexpected, itemIndex);
}

/**
 * The JSON of the error item `continueOnFail()` outputs for `error` (a
 * result of {@link toNodeError}): its message, reason code and status
 * facts. n8n's own errors carry the reason `n8n.error`.
 */
export function errorItemJson(error: NodeError): IDataObject {
  const facts = FACTS.get(error) ?? { reason: 'n8n.error' };
  return { error: error.message, ...facts };
}
