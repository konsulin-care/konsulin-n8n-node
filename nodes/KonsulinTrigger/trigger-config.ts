/**
 * Reads the trigger's node parameters and workflow settings into the
 * lib/inbound configuration. Nothing is validated here: lib/inbound
 * checks every member (an invalid one answers 500 `config.invalid`), so a
 * value is passed on as read, and a parameter n8n does not hold (hidden
 * for the chosen mode) is left out.
 */
import type { IWebhookFunctions, IWorkflowSettings } from 'n8n-workflow';

import type { InboundConfig } from '../../lib/inbound/types';

/** Separators of the allowed-senders list: commas and whitespace. */
const SENDER_SEPARATORS = /[\s,]+/;

/**
 * True only when the workflow settings explicitly save no successful,
 * failed or manual execution (decision record "Executions"); defaults do
 * not count.
 */
export function savesNoExecutions(settings: IWorkflowSettings): boolean {
  return (
    settings.saveDataSuccessExecution === 'none' &&
    settings.saveDataErrorExecution === 'none' &&
    settings.saveManualExecutions === false
  );
}

/** The sender policy from its parameters; the allowlist text is split into ids. */
function senderPolicyOf(mode: unknown, senders: unknown): unknown {
  if (mode !== 'allowlist') return { mode };
  const list =
    typeof senders === 'string'
      ? senders.split(SENDER_SEPARATORS).filter((sender) => sender !== '')
      : senders;
  return { mode, senders: list };
}

/**
 * The inbound configuration for this trigger.
 *
 * @param context - reads the node parameters
 * @param partyId - our party id, from the credential
 * @param executionSavingDisabled - see {@link savesNoExecutions}
 */
export function readTriggerConfig(
  context: Pick<IWebhookFunctions, 'getNodeParameter'>,
  partyId: string,
  executionSavingDisabled: boolean,
): InboundConfig {
  const value = (name: string): unknown => context.getNodeParameter(name, null);
  const members: Record<string, unknown> = {
    partyId,
    // Transitional until the node parameters use kind/respond (T7/T9).
    accept: value('kind') ?? (value('accept') === 'event' ? 'event' : 'invocation'),
    service: value('service'),
    senderPolicy: senderPolicyOf(value('senderPolicy'), value('senders')),
    maxPerSenderPerMinute: value('maxPerSenderPerMinute'),
    respond: value('respond') ?? 'node',
    maxAgeSeconds: value('maxAgeSeconds'),
    dataFormat: value('dataFormat'),
    eventPurposes: value('eventPurposes'),
    executionSavingDisabled,
  };
  for (const [name, member] of Object.entries(members)) {
    if (member === null) Reflect.deleteProperty(members, name);
  }
  // lib/inbound validates every member at run time (readInboundConfig).
  return members as unknown as InboundConfig;
}
