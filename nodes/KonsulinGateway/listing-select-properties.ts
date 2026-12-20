/**
 * Parameters of the listing lookup operations (Get Listing, Update
 * Listing): resolve a listing by its ID or by its exact name.
 */
import type { INodeProperties } from 'n8n-workflow';

const LISTING_LOOKUP_OPERATIONS = ['getListing', 'updateListing'];
const forListingLookup = { show: { operation: LISTING_LOOKUP_OPERATIONS } };

/** Parameters selecting a listing by ID or by name, in form order. */
export const listingSelectProperties: INodeProperties[] = [
  {
    displayName: 'Listing Selector',
    name: 'listingSelector',
    type: 'options',
    options: [
      { name: 'By ID', value: 'id', description: 'Look the listing up by its listing ID' },
      { name: 'By Name', value: 'name', description: 'Look the listing up by its exact name' },
    ],
    default: 'id',
    displayOptions: forListingLookup,
  },
  {
    displayName: 'Listing ID',
    name: 'listingId',
    type: 'string',
    required: true,
    default: '',
    description: 'The listing ID (for example lst_01HZY...)',
    displayOptions: { show: { operation: LISTING_LOOKUP_OPERATIONS, listingSelector: ['id'] } },
  },
  {
    displayName: 'Listing Name',
    name: 'listingLookupName',
    type: 'string',
    required: true,
    default: '',
    description: 'The exact name of the listing to look up',
    displayOptions: { show: { operation: LISTING_LOOKUP_OPERATIONS, listingSelector: ['name'] } },
  },
  {
    displayName: 'Name Filter',
    name: 'listingFilterName',
    type: 'string',
    default: '',
    description: 'Optional exact name filter; leave empty to list every listing',
    displayOptions: { show: { operation: ['listMyListings'] } },
  },
];
