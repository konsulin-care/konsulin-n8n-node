/**
 * Get Listing: outputs the owner row of a listing selected by ID
 * (`GET /v1/listings/{id}`) or by exact name (resolved through
 * `GET /v1/listings/mine?name=...`). GET is not a write method, so no
 * Idempotency-Key is sent.
 */
import type { IDataObject } from 'n8n-workflow';

import type { OperationInput } from '../execute';
import { resolveListing } from './listing-lookup';

/**
 * Get Listing: resolves the selected listing and outputs its owner row.
 *
 * @param input - the operation input
 * @returns the owner row as JSON
 */
export async function getListingOperation(input: OperationInput): Promise<IDataObject> {
  return await resolveListing(input);
}
