import type {
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	ICredentialsDecrypted,
	ICredentialTestFunctions,
	INodeCredentialTestResult,
	IDataObject
} from 'n8n-workflow';
import { NodeConnectionTypes, NodeOperationError, OperationalError } from 'n8n-workflow';
import { 
	createPrivateKey,
	createDecipheriv,
	createHmac,
	privateDecrypt,
	constants,
	timingSafeEqual,
} from 'node:crypto';

export class MsGraphNotificationDecrypter implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'Microsoft Graph Notification Decrypter',
		name: 'msGraphNotificationDecrypter',
		icon: { light: 'file:../../icons/graphAPI.png', dark: 'file:../../icons/graphAPI.png' },
		group: ['input'],
		version: [1],
		subtitle: '={{$parameter["operation"] + ": " + $parameter["resource"]}}',
		description: 'Decrypt Microsoft Graph notifications and extract resource data',
		defaults: {
			name: 'Microsoft Graph Notification Decrypter',
		},
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		usableAsTool: true,
		credentials: [
			{
				name: 'msGraphNotificationDecrypterApi',
				required: true,
				testedBy: 'encryptedKeyTest',
			}
		],
		properties: [
			{
				displayName: 'Resource',
				name: 'resource',
				type: 'options',
				noDataExpression: true,
				options: [
					{
						name: 'Change Notification Resource Data',
						value: 'resourceData',
						action: 'Resource data',
					}
				],
				default: 'resourceData',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: {
					show: {
						resource: ['resourceData'],
					},
				},
				options: [
					{
						name: 'Decode',
						value: 'decode',
						action: 'Decode resource data',
					}
				],
				default: 'decode',
			},
			{
				displayName: 'DataKey',
				name: 'dataKey',
				type: 'string',
				default: '',
				required: true,
				displayOptions: {
					show: {
						operation: ['decode'],
					},
				},
				description: 'Encrypted data key in base64 format from the Microsoft Graph notification payload',
			},
			{
				displayName: 'DataSignature',
				name: 'dataSignature',
				type: 'string',
				default: '',
				required: true,
				displayOptions: {
					show: {
						operation: ['decode'],
					},
				},
				description: 'HMAC-SHA256 signature for the encrypted data from the Microsoft Graph notification payload',
			},
			{
				displayName: 'Data',
				name: 'data',
				type: 'string',
				default: '',
				required: true,
				displayOptions: {
					show: {
						operation: ['decode'],
					},
				},
				description: 'Encrypted data in base64 format from the Microsoft Graph notification payload',
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const inputItemCount = items.length;

		let item: INodeExecutionData;

		for (let itemIndex = 0; itemIndex < inputItemCount; itemIndex++) {
			try {
				const resource = this.getNodeParameter('resource', itemIndex) as string;
				const operation = this.getNodeParameter('operation', itemIndex) as string;
				if (resource !== 'resourceData') {
					throw new NodeOperationError(this.getNode(), `Unknown resource: ${resource}`, {
						itemIndex,
					});
				}

				if (operation !== 'decode') {
					throw new NodeOperationError(this.getNode(), `Unknown operation: ${operation}`, {
						itemIndex,
					});
				}

				if (resource === 'resourceData') {
					if (operation === 'decode') {
						const dataKey = this.getNodeParameter('dataKey', itemIndex) as string;
						const dataSignature = this.getNodeParameter('dataSignature', itemIndex) as string;
						const data = this.getNodeParameter('data', itemIndex) as string;

						const credentials = await this.getCredentials('msGraphNotificationDecrypterApi');

            const payload: EncryptedContent = {
              dataKey,
              dataSignature,
              data,
            };

            const decryptedData = decryptNotification.call(
              this, 
              payload, 
              credentials.privateKey as string, 
              credentials.privateKeyPassword as string || undefined
            );

            item = items[itemIndex];
            item.json = decryptedData as IDataObject;

          }
        }

			} catch (error) {
				if (this.continueOnFail()) {
					items.push({ json: { ...items[itemIndex].json }, error, pairedItem: itemIndex });
				} else {
					if (error.context) {
						error.context.itemIndex = itemIndex;
						throw new NodeOperationError(this.getNode(), error, { itemIndex });
					}
					throw new NodeOperationError(this.getNode(), error, {
						itemIndex,
					});
				}
			}
		}

		return [items];
	}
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

export interface EncryptedContent {
  data: string;
  dataKey: string;
  dataSignature: string;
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
    throw new NodeOperationError(this.getNode(), 'Notification signature verification failed');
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