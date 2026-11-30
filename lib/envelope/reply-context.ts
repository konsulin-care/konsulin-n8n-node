/**
 * The context a reply handle carries from the trigger to the action node:
 * where and how the result of one verified invocation goes back. It is
 * validated strictly on both sides of the handle, so a handle can only
 * ever hold a context the action node can act on.
 */
import { isJsonObject, ownMember } from '../encoding/json';

/** How the invocation expects its result: in the HTTP response, or posted later. */
export type ReplyMode = 'sync' | 'async';

/**
 * Who answers the invocation's HTTP request: `now` when the trigger
 * already answered it (async, Respond: Immediately), `node` when the
 * workflow answers it through the Konsulin Gateway node (async in node
 * mode, and every sync invocation).
 */
export type ReplyRespond = 'now' | 'node';

/** A validated reply context. */
export interface ReplyContext {
  readonly v: 1;
  /** The caller party id (the delivery `sub`): the recipient of the reply. */
  readonly to: string;
  /** The service invoked. */
  readonly service: string;
  /** The delivery `webhook_id`. */
  readonly webhookId: string;
  readonly mode: ReplyMode;
  /** Who answers the HTTP request; always `node` for sync. */
  readonly respond: ReplyRespond;
  /** Sync only, required: when the reply must be sent by, in Unix MILLISECONDS. */
  readonly deadline?: number;
  /** Async only, optional: the gateway result ticket (`ks-result+jwt`). */
  readonly resultTicket?: string;
  /** Required with `resultTicket`: the ticket `exp`, in Unix SECONDS. */
  readonly resultTicketExp?: number;
}

const MEMBERS: ReadonlySet<string> = new Set([
  'v',
  'to',
  'service',
  'webhookId',
  'mode',
  'respond',
  'deadline',
  'resultTicket',
  'resultTicketExp',
]);

/** The members that depend on the mode. */
type ModeMembers = Pick<ReplyContext, 'deadline' | 'resultTicket' | 'resultTicketExp'>;

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value !== '';
}

function isPositiveInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

/** The async members: no deadline; a ticket and its expiry together or neither. */
function asyncMembers(value: Readonly<Record<string, unknown>>): ModeMembers | undefined {
  const resultTicket = ownMember(value, 'resultTicket');
  const resultTicketExp = ownMember(value, 'resultTicketExp');
  if (ownMember(value, 'deadline') !== undefined) return undefined;
  if (resultTicket === undefined && resultTicketExp === undefined) return {};
  if (!isNonEmptyString(resultTicket) || !isPositiveInteger(resultTicketExp)) return undefined;
  return { resultTicket, resultTicketExp };
}

/** The sync members: a deadline and no ticket members. */
function syncMembers(value: Readonly<Record<string, unknown>>): ModeMembers | undefined {
  const deadline = ownMember(value, 'deadline');
  const ticketless =
    ownMember(value, 'resultTicket') === undefined &&
    ownMember(value, 'resultTicketExp') === undefined;
  return isPositiveInteger(deadline) && ticketless ? { deadline } : undefined;
}

/** True for a respond value the mode allows: sync is always answered by the workflow. */
function isRespondFor(mode: ReplyMode, respond: unknown): respond is ReplyRespond {
  return respond === 'node' || (respond === 'now' && mode === 'async');
}

/**
 * Validates a reply context and returns a frozen copy with its members in
 * a fixed order (v, to, service, webhookId, mode, respond, then deadline
 * or resultTicket and resultTicketExp), or undefined. Rules: only known
 * members; v exactly 1; to, service and webhookId non-empty strings;
 * respond `node`, or `now` for async only (a context without it is
 * refused: who answers would be unknown); mode sync with a deadline
 * (positive whole milliseconds) and no ticket members, or async with no
 * deadline and either no ticket or a non-empty ticket with its expiry
 * (positive whole seconds).
 */
export function readReplyContext(value: unknown): ReplyContext | undefined {
  if (!isJsonObject(value) || Object.keys(value).some((name) => !MEMBERS.has(name))) {
    return undefined;
  }
  const to = ownMember(value, 'to');
  const service = ownMember(value, 'service');
  const webhookId = ownMember(value, 'webhookId');
  const mode = ownMember(value, 'mode');
  const respond = ownMember(value, 'respond');
  const common =
    ownMember(value, 'v') === 1 &&
    isNonEmptyString(to) &&
    isNonEmptyString(service) &&
    isNonEmptyString(webhookId);
  if (!common || (mode !== 'sync' && mode !== 'async')) return undefined;
  if (!isRespondFor(mode, respond)) return undefined;
  const specific = mode === 'sync' ? syncMembers(value) : asyncMembers(value);
  if (specific === undefined) return undefined;
  return Object.freeze({ v: 1, to, service, webhookId, mode, respond, ...specific });
}
