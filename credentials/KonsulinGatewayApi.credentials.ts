import type { ICredentialType, INodeProperties, Icon } from 'n8n-workflow';

/**
 * Konsulin Gateway API: key custody and gateway identity for the Konsulin
 * nodes. It has no `authenticate` block on purpose, so generic HTTP
 * nodes cannot use it; the Konsulin nodes test it (`testedBy`) by
 * checking that the gateway publishes this party's keys.
 */
export class KonsulinGatewayApi implements ICredentialType {
  name = 'konsulinGatewayApi';

  displayName = 'Konsulin Gateway API';

  icon: Icon = {
    light: 'file:../nodes/KonsulinTrigger/konsulin.svg',
    dark: 'file:../nodes/KonsulinTrigger/konsulin.dark.svg',
  };

  documentationUrl = 'https://github.com/konsulin-care/konsulin-n8n-node#readme';

  properties: INodeProperties[] = [
    {
      displayName: 'Gateway URL',
      name: 'gatewayUrl',
      type: 'string',
      required: true,
      default: '',
      placeholder: 'https://gateway.example.com',
      description: 'The https origin of the gateway: no path, query or credentials',
    },
    {
      displayName: 'Party ID',
      name: 'partyId',
      type: 'string',
      required: true,
      default: '',
      description: 'Our party ID: the only audience accepted, and the issuer we sign as',
    },
    {
      displayName: 'Signing Algorithm',
      name: 'signingAlgorithm',
      type: 'options',
      required: true,
      options: [
        { name: 'EdDSA (Ed25519)', value: 'EdDSA' },
        { name: 'ES256 (P-256)', value: 'ES256' },
      ],
      default: 'EdDSA',
      description: 'The algorithm of the signing key; the key must be of this type',
    },
    {
      displayName: 'Signing Private Key',
      name: 'signingPrivateKey',
      type: 'string',
      typeOptions: { password: true, rows: 4 },
      required: true,
      default: '',
      description: 'Unencrypted PKCS#8 PEM, private JWK, or the raw base64 form of the SDK',
    },
    {
      displayName: 'Key ID',
      name: 'kid',
      type: 'string',
      default: '',
      description:
        'The kid registered for the signing key. Leave empty to use its RFC 7638 thumbprint.',
    },
    {
      displayName: 'Encryption Private Key',
      name: 'encryptionPrivateKey',
      type: 'string',
      typeOptions: { password: true, rows: 4 },
      required: true,
      default: '',
      description: 'The single X25519 key: unencrypted PKCS#8 PEM, private JWK, or raw base64',
    },
    {
      displayName: 'TLS SPKI Pins',
      name: 'tlsSpkiPins',
      type: 'string',
      typeOptions: { rows: 2 },
      default: '',
      placeholder: 'sha256/...',
      description:
        'Optional sha256/&lt;base64&gt; pins of the gateway TLS key, separated by commas or line breaks. They add to certificate validation, never replace it.',
    },
  ];
}
