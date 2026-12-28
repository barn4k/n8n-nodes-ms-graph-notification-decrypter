import type {
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	IDataObject
} from 'n8n-workflow';
import { NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';

import { decryptNotification, EncryptedContent } from './utils/encryption';
import { generateCertificates } from './utils/certificates';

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
				displayOptions: {
					show: {
						resource: ['resourceData']
					},
				},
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
						value: 'resourceData'
					},
					{
						name: 'Certificates for Microsoft Graph Subscription',
						value: 'encryptionCertificate'
					},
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
			// Decoding Microsoft Graph Notification Resource Data
			{
				displayName: 'DataKey',
				name: 'dataKey',
				type: 'string',
				default: '',
				required: true,
				displayOptions: {
					show: {
						operation: ['decode'],
						resource: ['resourceData'],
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
						resource: ['resourceData'],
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
						resource: ['resourceData'],
					},
				},
				description: 'Encrypted data in base64 format from the Microsoft Graph notification payload',
			},
			// Certificate Management
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: {
					show: {
						resource: ['encryptionCertificate'],
					},
				},
				options: [
					{
						name: 'Generate Certificate Pair',
						value: 'generate',
						action: 'Generate X.509 certificate pair',
					}
				],
				default: 'generate',
			},
			{
				displayName: 'Common Name',
				name: 'commonName',
				type: 'string',
				default: '',
				required: true,
				displayOptions: {
					show: {
						resource: ['encryptionCertificate'],
						operation: ['generate'],
					},
				},
				description: 'Common name for the certificate',
			},
			{
				displayName: 'Key Size',
				name: 'keySize',
				type: 'number',
				default: 2048,
				required: true,
				displayOptions: {
					show: {
						resource: ['encryptionCertificate'],
						operation: ['generate'],
					},
				},
				description: 'Size of the private key in bits',
			},
			{
				displayName: 'Validity in Days',
				name: 'validityDays',
				type: 'number',
				default: 365,
				required: true,
				displayOptions: {
					show: {
						resource: ['encryptionCertificate'],
						operation: ['generate'],
					},
				},
				description: 'Number of days the certificate will be valid',
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				displayOptions: {
					show: {
						resource: ['encryptionCertificate'],
						operation: ['generate'],
					},
				},
				options: [
					{
						displayName: 'Password for Private Key',
						name: 'privateKeyPassword',
						type: 'string',
						typeOptions: { password: true },
						default: '',
						description: 'Password to encrypt the private key (optional)',
					}
				]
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
				if (resource !== 'resourceData' && resource !== 'encryptionCertificate') {
					throw new NodeOperationError(this.getNode(), `Unknown resource: ${resource}`, {
						itemIndex,
					});
				}

				if (operation !== 'decode' && operation !== 'generate') {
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
				} else if (resource === 'encryptionCertificate') {
          if (operation === 'generate') {
            const commonName = this.getNodeParameter('commonName', itemIndex) as string;
            const keySize = this.getNodeParameter('keySize', itemIndex) as number;
            const validityDays = this.getNodeParameter('validityDays', itemIndex) as number;
            const options = this.getNodeParameter('options', itemIndex) as IDataObject;
            const privateKeyPassword = options.privateKeyPassword as string || undefined;

            const certificates = generateCertificates.call(
              this, 
              commonName, 
              keySize, 
              validityDays, 
              privateKeyPassword, 
              itemIndex
            );

            const privateKey = await this.helpers.prepareBinaryData(
              certificates.privateKey,
              'private-key.pem',
              'application/x-pem-file',
            );

            const certificate = await this.helpers.prepareBinaryData(
              certificates.certificate,
              'certificate.pem',
              'application/x-pem-file',
            );

            item = items[itemIndex];
            item.json = {
              encryptionCertificate: certificates.encryptionCertificate,
              thumbprint: certificates.thumbprint,
            };
            item.binary = {
              privateKey,
              certificate,
            };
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

