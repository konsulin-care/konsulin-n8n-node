/**
 * Validation of the trigger configuration. The adapter reads node
 * parameters that may hold anything, so every member is checked at run
 * time; an invalid configuration is a 500 (`config.invalid`) before any
 * request content is looked at.
 */
import { DEFAULT_MAX_AGE_SECONDS, MAX_MAX_AGE_SECONDS } from '../envelope/wrapper';
import { isSafePathId } from '../gateway/request-url';
import { EVENT_PURPOSES } from '../tokens/kinds';
import type { AcceptMode, DataFormat, InboundConfig, RespondMode } from './types';

/** The checked settings of an invocation trigger (async, sync or both). */
export interface InvocationSettings {
  readonly kind: 'invocation';
  readonly partyId: string;
  readonly accept: Exclude<AcceptMode, 'event'>;
  readonly service: string;
  /** The allowlist, or undefined for any sender. */
  readonly senders: readonly string[] | undefined;
  readonly maxPerSenderPerMinute: number | undefined;
  /** `node` whenever sync replies are possible (sync, both). */
  readonly respond: RespondMode;
  readonly maxAgeSeconds: number;
  readonly dataFormat: DataFormat;
}

/** The checked settings of a gateway-event trigger. */
export interface EventSettings {
  readonly kind: 'event';
  readonly partyId: string;
  readonly eventPurposes: readonly string[];
}

/** Checked trigger settings. */
export type InboundSettings = InvocationSettings | EventSettings;

const INVOCATION_MODES: readonly unknown[] = ['async', 'sync', 'both'];
const RESPOND_MODES: readonly unknown[] = ['immediately', 'node'];
const DATA_FORMATS: readonly unknown[] = ['json', 'text', 'binary'];

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value !== '';
}

/** A frozen copy of a non-empty array whose every item passes `valid`, else undefined. */
function nonEmptyList(
  value: unknown,
  valid: (item: unknown) => boolean,
): readonly string[] | undefined {
  if (!Array.isArray(value) || value.length === 0) return undefined;
  const items = value as readonly unknown[];
  return items.every(valid) ? Object.freeze([...(items as readonly string[])]) : undefined;
}

/** The allowlist (or null for any sender); undefined for an invalid policy. */
function readSenders(policy: unknown): readonly string[] | null | undefined {
  if (typeof policy !== 'object' || policy === null) return undefined;
  const { mode, senders } = policy as { mode?: unknown; senders?: unknown };
  if (mode === 'any') return null;
  return mode === 'allowlist' ? nonEmptyList(senders, isNonEmptyString) : undefined;
}

function isOptionalCount(value: unknown): boolean {
  return (
    value === undefined || (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0)
  );
}

/** The freshness window in seconds, or undefined when invalid. */
function readMaxAge(value: unknown): number | undefined {
  if (value === undefined) return DEFAULT_MAX_AGE_SECONDS;
  const valid =
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_MAX_AGE_SECONDS;
  return valid ? value : undefined;
}

/** A configuration as read from node parameters: any member may hold anything. */
type LooseConfig = Readonly<Partial<Record<keyof InboundConfig, unknown>>>;

function readInvocation(config: LooseConfig, partyId: string): InvocationSettings | undefined {
  const { accept, service, respond, dataFormat, maxPerSenderPerMinute } = config;
  const senders = readSenders(config.senderPolicy);
  const maxAgeSeconds = readMaxAge(config.maxAgeSeconds);
  const valid =
    INVOCATION_MODES.includes(accept) &&
    isNonEmptyString(service) &&
    senders !== undefined &&
    isOptionalCount(maxPerSenderPerMinute) &&
    // Only async reads the respond mode; sync and both always answer from the workflow.
    (accept !== 'async' || RESPOND_MODES.includes(respond)) &&
    maxAgeSeconds !== undefined &&
    DATA_FORMATS.includes(dataFormat);
  if (!valid) return undefined;
  return Object.freeze({
    kind: 'invocation',
    partyId,
    accept: accept as InvocationSettings['accept'],
    service,
    senders: senders ?? undefined,
    maxPerSenderPerMinute: maxPerSenderPerMinute as number | undefined,
    respond: accept === 'async' ? (respond as RespondMode) : 'node',
    maxAgeSeconds,
    dataFormat: dataFormat as DataFormat,
  });
}

/**
 * Checks a trigger configuration and returns frozen settings, or
 * undefined when anything is invalid. Rules: `partyId` is a valid party
 * id; invocations (async, sync, both) need a non-empty `service`, an
 * allowlist of at least one non-empty id or the explicit any-sender
 * policy, an optional non-negative integer rate limit, a known respond
 * mode for async (sync and both ignore it and always use `node`, since
 * n8n omits the hidden parameter), a window of 1 to 900 s
 * (default 300) and a known data format; events need at least one of the
 * four gateway event purposes. Members a mode does not use are ignored.
 *
 * @param config - an {@link InboundConfig}, checked as if it could hold anything
 */
export function readInboundConfig(config: unknown): InboundSettings | undefined {
  if (typeof config !== 'object' || config === null) return undefined;
  const loose = config as LooseConfig;
  const { partyId } = loose;
  if (typeof partyId !== 'string' || !isSafePathId(partyId)) return undefined;
  if (loose.accept !== 'event') return readInvocation(loose, partyId);
  const eventPurposes = nonEmptyList(loose.eventPurposes, (item) =>
    EVENT_PURPOSES.includes(item as string),
  );
  return eventPurposes === undefined
    ? undefined
    : Object.freeze({ kind: 'event', partyId, eventPurposes });
}
