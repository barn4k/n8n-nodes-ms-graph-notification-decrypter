import type {
	IExecuteFunctions,
	ICredentialsDecrypted,
	ICredentialTestFunctions,
	INodeCredentialTestResult,
} from 'n8n-workflow';
import { NodeOperationError, OperationalError } from 'n8n-workflow';
import { 
	createPrivateKey,
	createDecipheriv,
	createHmac,
	privateDecrypt,
	constants,
	timingSafeEqual,
} from 'node:crypto';

export interface EncryptedContent {
  data: string;
  dataKey: string;
  dataSignature: string;
}

export async function encryptedKeyTest(
	this: ICredentialTestFunctions,
	credential: ICredentialsDecrypted,
): Promise<INodeCredentialTestResult> {
	const credentials = credential.data;
	const credKey = credentials?.privateKey as string
	const credPass = credentials?.privateKeyPassword as string || undefined

	const privateKey = createPrivateKey({
			key: credKey,
			format: 'pem',
			passphrase: credPass,
	});

	if (privateKey.type !== 'private') {
		throw new OperationalError('Provided key is not a private key');
	}

	if (privateKey.asymmetricKeyType !== 'rsa') {
		throw new OperationalError('Only RSA private keys are supported');
	}

	return {
		status: 'OK',
		message: 'Certificate is valid',
	};
}


export function decryptNotification(
	this: IExecuteFunctions,
  content: EncryptedContent,
  privateKey: string,
  passphrase?: string,
): Record<string, unknown> {
  // 1. Decrypt AES key using RSA-OAEP-SHA1
  const symmetricKey = privateDecrypt(
    {
      key: privateKey,
      passphrase,
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha1',
    },
    Buffer.from(content.dataKey, 'base64'),
  );

  // 2. Verify HMAC-SHA256 before decryption
  const encryptedData = Buffer.from(content.data, 'base64');

  const actualSignature = createHmac('sha256', symmetricKey)
    .update(encryptedData)
    .digest();

  const expectedSignature = Buffer.from(
    content.dataSignature,
    'base64',
  );

  if ( actualSignature.length !== expectedSignature.length || !timingSafeEqual(actualSignature, expectedSignature) ) {
    throw new NodeOperationError(this.getNode(), 'Change Notification signature verification failed');
  }

  // 3. Decrypt AES-256-CBC
  const iv = symmetricKey.subarray(0, 16);

  const decipher = createDecipheriv(
    'aes-256-cbc',
    symmetricKey,
    iv,
  );

  const decrypted = Buffer.concat([
    decipher.update(encryptedData),
    decipher.final(),
  ]);

  // 4. Parse JSON
  return JSON.parse(decrypted.toString('utf8'));
}