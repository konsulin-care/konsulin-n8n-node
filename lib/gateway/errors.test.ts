import { describe, expect, it } from 'vitest';

import { KonsulinError } from '../errors';
import {
  GatewayError,
  GatewayRequestError,
  GatewayUnavailableError,
  PaymentRequiredError,
  TransportError,
} from './errors';
import type { GatewayErrorCode, TransportErrorCode } from './errors';

describe('GatewayError', () => {
  const codes: GatewayErrorCode[] = [
    'gateway.origin',
    'gateway.path',
    'gateway.input',
    'gateway.idempotency_key',
    'gateway.response_size',
    'gateway.transport',
    'gateway.payment_required',
    'gateway.request',
    'gateway.outcome_unknown',
    'gateway.party_id',
    'gateway.party_unknown',
    'gateway.party_keys_unavailable',
    'gateway.enc_key',
    'gateway.pin_config',
    'gateway.pin_mismatch',
    'gateway.pin_unconfirmed',
    'gateway.hostname',
  ];

  it.each(codes)('%s carries its code and a constant message', (code) => {
    const error = new GatewayError(code);
    expect(error).toBeInstanceOf(KonsulinError);
    expect(error.name).toBe('GatewayError');
    expect(error.code).toBe(code);
    expect(error.message).not.toBe('');
    expect(error.message).toBe(new GatewayError(code).message);
  });

  it('gives every code a distinct message', () => {
    expect(new Set(codes.map((code) => new GatewayError(code).message)).size).toBe(codes.length);
  });
});

describe('PaymentRequiredError', () => {
  it('is a terminal 402 with the gateway code when one was given', () => {
    const error = new PaymentRequiredError('GW-PAY-001');
    expect(error).toBeInstanceOf(GatewayError);
    expect(error.name).toBe('PaymentRequiredError');
    expect(error.code).toBe('gateway.payment_required');
    expect(error.status).toBe(402);
    expect(error.gatewayCode).toBe('GW-PAY-001');
    expect(error.message).toBe(new GatewayError('gateway.payment_required').message);
  });

  it('leaves the gateway code undefined when the body carried none', () => {
    expect(new PaymentRequiredError(undefined).gatewayCode).toBeUndefined();
  });
});

describe('GatewayRequestError', () => {
  it('carries the status and gateway code, never the message text', () => {
    const error = new GatewayRequestError(404, 'GW-PARTY-001');
    expect(error).toBeInstanceOf(GatewayError);
    expect(error.name).toBe('GatewayRequestError');
    expect(error.code).toBe('gateway.request');
    expect(error.status).toBe(404);
    expect(error.gatewayCode).toBe('GW-PARTY-001');
    expect(error.message).toBe(new GatewayError('gateway.request').message);
  });

  it('leaves the gateway code undefined when the body carried none', () => {
    expect(new GatewayRequestError(400, undefined).gatewayCode).toBeUndefined();
  });
});

describe('GatewayUnavailableError', () => {
  it('reports an unknown outcome with the attempts made and the last status', () => {
    const error = new GatewayUnavailableError(3, 503);
    expect(error).toBeInstanceOf(GatewayError);
    expect(error.name).toBe('GatewayUnavailableError');
    expect(error.code).toBe('gateway.outcome_unknown');
    expect(error.attempts).toBe(3);
    expect(error.lastStatus).toBe(503);
  });

  it('has no last status when the last attempt failed in transit', () => {
    expect(new GatewayUnavailableError(3, undefined).lastStatus).toBeUndefined();
  });
});

describe('TransportError', () => {
  const codes: TransportErrorCode[] = [
    'transport.network',
    'transport.timeout',
    'transport.too_large',
  ];

  it.each(codes)('%s carries its code and a constant message', (code) => {
    const error = new TransportError(code);
    expect(error).toBeInstanceOf(KonsulinError);
    expect(error.name).toBe('TransportError');
    expect(error.code).toBe(code);
    expect(error.message).not.toBe('');
  });

  it('gives every code a distinct message', () => {
    expect(new Set(codes.map((code) => new TransportError(code).message)).size).toBe(codes.length);
  });

  it('counts network failures and timeouts as in transit, an oversized response not', () => {
    expect(new TransportError('transport.network').inTransit).toBe(true);
    expect(new TransportError('transport.timeout').inTransit).toBe(true);
    expect(new TransportError('transport.too_large').inTransit).toBe(false);
  });
});
