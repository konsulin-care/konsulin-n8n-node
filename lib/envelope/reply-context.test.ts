import { describe, expect, it } from 'vitest';

import { CALLER, SERVICE } from '../../test/helpers/gateway-tokens';
import { readReplyContext } from './reply-context';

type Members = Record<string, unknown>;

const DEADLINE_MS = 1_767_225_613_000;
const TICKET_EXP = 1_767_226_500;

function context(overrides: Members = {}): Members {
  const members: Members = {
    v: 1,
    to: CALLER,
    service: SERVICE,
    webhookId: 'wh-test-1',
    mode: 'sync',
    respond: 'node',
    deadline: DEADLINE_MS,
    ...overrides,
  };
  for (const name of Object.keys(members)) {
    if (members[name] === undefined) Reflect.deleteProperty(members, name);
  }
  return members;
}

const asyncContext = (overrides: Members = {}): Members =>
  context({ mode: 'async', deadline: undefined, ...overrides });

describe('readReplyContext', () => {
  it('accepts a sync context with a deadline and returns a frozen copy', () => {
    const input = context();
    const read = readReplyContext(input);
    expect(read).toEqual(input);
    expect(read).not.toBe(input);
    expect(Object.isFrozen(read)).toBe(true);
  });

  it('accepts an async context with or without a result ticket and its expiry', () => {
    expect(readReplyContext(asyncContext())).toEqual(asyncContext());
    const withTicket = asyncContext({ resultTicket: 'ticket', resultTicketExp: TICKET_EXP });
    expect(readReplyContext(withTicket)).toEqual(withTicket);
  });

  it('accepts an async context the trigger answered immediately (respond now)', () => {
    const immediate = asyncContext({ respond: 'now' });
    expect(readReplyContext(immediate)).toEqual(immediate);
  });

  it('requires respond: node or now, and node for sync (the workflow always answers)', () => {
    for (const respond of [undefined, '', 'immediately', 'NOW', 'deferred', 1, null, true]) {
      expect(readReplyContext(context({ respond })), `sync ${String(respond)}`).toBeUndefined();
      expect(readReplyContext(asyncContext({ respond })), String(respond)).toBeUndefined();
    }
    expect(readReplyContext(context({ respond: 'now' }))).toBeUndefined();
  });

  it('returns the members in a fixed order whatever the input order', () => {
    const shuffled = {
      resultTicketExp: TICKET_EXP,
      mode: 'async',
      respond: 'now',
      resultTicket: 'ticket',
      webhookId: 'wh',
      service: SERVICE,
      to: CALLER,
      v: 1,
    };
    expect(Object.keys(readReplyContext(shuffled) ?? {})).toEqual([
      'v',
      'to',
      'service',
      'webhookId',
      'mode',
      'respond',
      'resultTicket',
      'resultTicketExp',
    ]);
    const sync = {
      deadline: DEADLINE_MS,
      respond: 'node',
      mode: 'sync',
      webhookId: 'wh',
      service: SERVICE,
      to: CALLER,
      v: 1,
    };
    expect(Object.keys(readReplyContext(sync) ?? {})).toEqual([
      'v',
      'to',
      'service',
      'webhookId',
      'mode',
      'respond',
      'deadline',
    ]);
  });

  it('refuses a value that is not an object', () => {
    for (const value of [null, undefined, 'context', 1, [context()]]) {
      expect(readReplyContext(value), JSON.stringify(value)).toBeUndefined();
    }
  });

  it('refuses unknown members', () => {
    for (const name of ['data', 'from', 'replyTo', 'deadlineMs', '__proto__']) {
      const members = JSON.parse(
        JSON.stringify(context()).replace(/^\{/, `{"${name}":1,`),
      ) as unknown;
      expect(readReplyContext(members), name).toBeUndefined();
    }
  });

  it('refuses any version but the number 1', () => {
    for (const v of [undefined, 2, '1', 1.5, true]) {
      expect(readReplyContext(context({ v })), JSON.stringify(v)).toBeUndefined();
    }
  });

  it('refuses a to, service or webhookId that is not a non-empty string', () => {
    for (const name of ['to', 'service', 'webhookId']) {
      for (const value of [undefined, '', 1, null, ['x']]) {
        expect(
          readReplyContext(context({ [name]: value })),
          `${name} ${String(value)}`,
        ).toBeUndefined();
      }
    }
  });

  it('refuses a mode other than sync or async', () => {
    for (const mode of [undefined, 'SYNC', 'event', '', 1]) {
      expect(readReplyContext(context({ mode })), String(mode)).toBeUndefined();
    }
  });

  it('requires a sync deadline in positive whole milliseconds and refuses ticket members', () => {
    for (const deadline of [
      undefined,
      0,
      -1,
      1.5,
      String(DEADLINE_MS),
      Number.NaN,
      2 ** 53,
      null,
    ]) {
      expect(readReplyContext(context({ deadline })), String(deadline)).toBeUndefined();
    }
    expect(readReplyContext(context({ resultTicket: 'ticket' }))).toBeUndefined();
    expect(readReplyContext(context({ resultTicketExp: TICKET_EXP }))).toBeUndefined();
  });

  it('refuses an async deadline and a result ticket without its expiry or the reverse', () => {
    expect(readReplyContext(asyncContext({ deadline: DEADLINE_MS }))).toBeUndefined();
    expect(readReplyContext(asyncContext({ resultTicket: 'ticket' }))).toBeUndefined();
    expect(readReplyContext(asyncContext({ resultTicketExp: TICKET_EXP }))).toBeUndefined();
    for (const resultTicket of ['', 1, null]) {
      const members = asyncContext({ resultTicket, resultTicketExp: TICKET_EXP });
      expect(readReplyContext(members), String(resultTicket)).toBeUndefined();
    }
    for (const resultTicketExp of [0, -1, 1.5, String(TICKET_EXP), null]) {
      const members = asyncContext({ resultTicket: 'ticket', resultTicketExp });
      expect(readReplyContext(members), String(resultTicketExp)).toBeUndefined();
    }
  });
});
