import type {
	Icon,
	ICredentialType,
	INodeProperties,
} from 'n8n-workflow';


export class MsGraphNotificationDecrypterApi implements ICredentialType {
	name = 'msGraphNotificationDecrypterApi';

	displayName = 'Microsoft Graph Notification Decrypter API';

	icon: Icon = { light: 'file:../icons/graphAPI.png', dark: 'file:../icons/graphAPI.png' };

	documentationUrl =
		'https://learn.microsoft.com/en-us/graph/change-notifications-with-resource-data?tabs=csharp#decrypting-resource-data-from-change-notifications';

	properties: INodeProperties[] = [
		{
			displayName: 'Private Key',
			name: 'privateKey',
			description: 'The PEM private key used to decrypt the resource data from Microsoft Graph notifications.',
			type: 'string',
			typeOptions: { rows: 4, password: true },
			default: '',
		},
		{
			displayName: 'Private Key Password',
			name: 'privateKeyPassword',
			description: 'The password for the PEM private key. Optional if the private key is not password-protected.',
			type: 'string',
			typeOptions: { password: true },
			default: '',
		}
	];
}
