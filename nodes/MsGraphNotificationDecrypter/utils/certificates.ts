import { IExecuteFunctions, NodeOperationError } from 'n8n-workflow';
// eslint-disable-next-line @n8n/community-nodes/no-restricted-imports
import * as forge from 'node-forge';
import { createHash } from 'node:crypto';


export interface GeneratedCertificates {
  privateKey: Buffer;
  certificate: Buffer;
  encryptionCertificate: string;
  thumbprint: string;
}

export function generateCertificates(
  this: IExecuteFunctions,
  commonName: string,
  keySize = 2048,
  validityDays = 365,
  privateKeyPassword?: string,
  itemIndex?: number
): GeneratedCertificates {
  const keys = forge.pki.rsa.generateKeyPair({
    bits: keySize,
    e: 0x10001,
  });

  if (privateKeyPassword !== undefined && privateKeyPassword.length === 0) {
  throw new NodeOperationError(this.getNode(), 'Private key password cannot be empty', {
    itemIndex,
  });
}

  const cert = forge.pki.createCertificate();

  cert.publicKey = keys.publicKey;
  cert.serialNumber = forge.util.bytesToHex(
    forge.random.getBytesSync(16),
  );

  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date(
    Date.now() + validityDays * 86400000,
  );

  const attributes = [{
    name: 'commonName',
    value: commonName,
  }];

  cert.setSubject(attributes);
  cert.setIssuer(attributes);

  cert.setExtensions([
    {
      name: 'basicConstraints',
      cA: false,
    },
    {
      name: 'keyUsage',
      digitalSignature: true,
      keyEncipherment: true,
    },
  ]);

  cert.sign(keys.privateKey, forge.md.sha256.create());

  const privateKeyPem = privateKeyPassword
    ? forge.pki.encryptRsaPrivateKey(
        keys.privateKey,
        privateKeyPassword,
        {
            algorithm: 'aes256',
        },
        )
    : forge.pki.privateKeyToPem(keys.privateKey);

  const certificatePem = forge.pki.certificateToPem(cert);

  const certificateDer = Buffer.from(
    forge.asn1.toDer(
      forge.pki.certificateToAsn1(cert),
    ).getBytes(),
    'binary',
  );

  return {
    privateKey: Buffer.from(privateKeyPem),
    certificate: Buffer.from(certificatePem),

    // Value for Microsoft Graph subscription
    encryptionCertificate: certificateDer.toString('base64'),

    thumbprint: createHash('sha1')
      .update(certificateDer)
      .digest('hex')
      .toUpperCase(),
  };
}