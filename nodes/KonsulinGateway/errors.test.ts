import { NodeApiError, NodeOperationError } from 'n8n-workflow';
import type { INode } from 'n8n-workflow';
import { describe, expect, it } from 'vitest';

import { ReplyHandleError } from '../../lib/envelope/errors';
import {
  GatewayError,
  GatewayRequestError,
  GatewayUnavailableError,
  PaymentRequiredError,
} from '../../lib/gateway/errors';
import { ActionError, ListingRefusedError, errorItemJson, toNodeError } from './errors';

const NODE: INode = {
  id: 'node-2',
  name: 'Konsulin Gateway',
  type: '@konsulin/n8n-nodes-konsulin.konsulinGateway',
  typeVersion: 1,
  position: [0, 0],
  parameters: {},
};

/** Narrows a mapped error to the NodeApiError it must be, failing otherwise. */
function apiError(error: unknown): NodeApiError {
  if (!(error instanceof NodeApiError)) throw new Error('expected a NodeApiError');
  return error;
}

describe('toNodeError: gateway answers', () => {
  it.each([
    [400, 'GW-REQ-001', 'The gateway refused the listing as invalid'],
    [
      401,
      'GW-AUTH-001',
      "The gateway refused the party token; check the credential's signing key and Key ID",
    ],
    [403, 'GW-AUTH-003', 'The gateway refused the listing request: this party is not active'],
    [404, 'GW-PAY-005', 'No listing with this ID belongs to this party'],
    [
      409,
      'GW-PAY-008',
      "A listing with this name already exists among this party's active listings",
    ],
    [409, 'GW-API-002', 'The same request is still in progress'],
    [409, undefined, 'The same request is still in progress'],
    [422, 'GW-PAY-009', 'This Idempotency Key was already used with a different request'],
  ])('maps a listing refusal %i %s to its own sentence', (status, code, message) => {
    const error = toNodeError(NODE, new ListingRefusedError(status, code), 1);
    expect(error).toBeInstanceOf(NodeApiError);
    expect(error.message).toBe(message);
    expect(apiError(error).httpCode).toBe(String(status));
    expect(errorItemJson(error)).toEqual({
      error: message,
      reason: 'gateway.request',
      status,
      ...(code === undefined ? {} : { gatewayCode: code }),
    });
  });

  it('maps a terminal refusal to a NodeApiError carrying the status and gateway code', () => {
    const error = toNodeError(NODE, new GatewayRequestError(404, 'GW-PARTY-001'), 3);
    expect(error).toBeInstanceOf(NodeApiError);
    expect(error.message).toBe('The gateway refused the request with status 404');
    expect(apiError(error).httpCode).toBe('404');
    expect(error.description).toBe('Reason: gateway.request; gateway code GW-PARTY-001');
    expect(error.context['itemIndex']).toBe(3);
    expect(errorItemJson(error)).toEqual({
      error: 'The gateway refused the request with status 404',
      reason: 'gateway.request',
      status: 404,
      gatewayCode: 'GW-PARTY-001',
    });
  });

  it('maps 402 to a payment-required NodeApiError', () => {
    const error = toNodeError(NODE, new PaymentRequiredError(undefined), 0);
    expect(error).toBeInstanceOf(NodeApiError);
    expect(error.message).toBe('The gateway answered 402 Payment Required');
    expect(apiError(error).httpCode).toBe('402');
    expect(error.description).toBe('Reason: gateway.payment_required');
    expect(errorItemJson(error)).toEqual({
      error: 'The gateway answered 402 Payment Required',
      reason: 'gateway.payment_required',
      status: 402,
    });
  });

  it('maps exhausted retries to an outcome-unknown NodeApiError with the last status', () => {
    const error = toNodeError(NODE, new GatewayUnavailableError(3, 503), 0);
    expect(error.message).toBe(
      'The gateway gave no final answer after 3 attempts; the outcome is unknown',
    );
    expect(apiError(error).httpCode).toBe('503');
    expect(errorItemJson(error)).toMatchObject({ reason: 'gateway.outcome_unknown', status: 503 });
  });

  it('leaves out the status when the last attempt failed in transit', () => {
    const error = toNodeError(NODE, new GatewayUnavailableError(3, undefined), 0);
    expect(apiError(error).httpCode).toBeNull();
    expect(errorItemJson(error)).toEqual({
      error: 'The gateway gave no final answer after 3 attempts; the outcome is unknown',
      reason: 'gateway.outcome_unknown',
    });
  });
});

describe('toNodeError: everything else', () => {
  it('phrases known reason codes for workflow builders', () => {
    const error = toNodeError(NODE, new ReplyHandleError('reply.invalid'), 1);
    expect(error).toBeInstanceOf(NodeOperationError);
    expect(error.message).toBe('The reply handle is not valid for this credential');
    expect(error.description).toBe('Reason: reply.invalid');
    expect(error.context['itemIndex']).toBe(1);
  });

  it("uses a lib error's own constant message, as a sentence, for other codes", () => {
    const error = toNodeError(NODE, new GatewayError('gateway.path'), 0);
    expect(error.message).toBe('Request path must be a plain path under /v1/');
    expect(errorItemJson(error)).toEqual({
      error: 'Request path must be a plain path under /v1/',
      reason: 'gateway.path',
    });
  });

  it('keeps the constant message of a node refusal', () => {
    const error = toNodeError(NODE, new ActionError('reply.deadline'), 0);
    expect(error.message).toMatch(/deadline/);
    expect(errorItemJson(error)).toMatchObject({ reason: 'reply.deadline' });
  });

  it("passes n8n's own node errors through unchanged", () => {
    const original = new NodeOperationError(NODE, 'No binary data property "data" exists');
    expect(toNodeError(NODE, original, 0)).toBe(original);
    expect(errorItemJson(original)).toEqual({
      error: 'No binary data property "data" exists',
      reason: 'n8n.error',
    });
  });

  it('never repeats the message of an unexpected error', () => {
    const original = new Error('detail that must not leak');
    const error = toNodeError(NODE, original, 2);
    expect(error).toBeInstanceOf(NodeOperationError);
    expect(error.message).toBe('The operation failed unexpectedly');
    expect(error.cause).not.toBe(original);
    expect(error.cause).toHaveProperty('message', 'The operation failed unexpectedly');
    expect(errorItemJson(error)).toEqual({
      error: 'The operation failed unexpectedly',
      reason: 'internal.unexpected',
    });
  });

  it('attaches no lib error as the cause', () => {
    for (const original of [
      new GatewayRequestError(400, undefined),
      new GatewayError('gateway.path'),
    ]) {
      expect(toNodeError(NODE, original, 0).cause).not.toBeInstanceOf(GatewayError);
    }
  });
});
