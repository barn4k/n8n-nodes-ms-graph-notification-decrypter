# n8n-nodes-ms-graph-notification-decrypter

This is an n8n community node. It lets you decrypt resource data from the MS Graph Change Notification Service in your n8n workflows.

[n8n](https://n8n.io/) is a [fair-code licensed](https://docs.n8n.io/n8n-community-license/) workflow automation platform.

[Installation](#installation)
[Operations](#operations)
[Credentials](#credentials)
[Compatibility](#compatibility)
[Usage](#usage)
[Resources](#resources)
[Version history](#version-history)

## Installation

Follow the [installation guide](https://docs.n8n.io/integrations/community-nodes/installation/) in the n8n community nodes documentation.

## Operations
The node has two operations:
1. **Decode** - decode encrypted payload. It also compares the signatures.
2. **Generate Certificate Pair** - generate private key and self-signed x.509 public certificate for graph service (via node-forge library)

## Credentials

This node requires private PEM certificate, that us linked to the change notification in order to decrypt resource data.

## Compatibility

n8n v2.x and onwards

[!IMPORTANT]
the node uses non-default node-forge library for creation x.509 certificate.

## Resources

* [n8n community nodes documentation](https://docs.n8n.io/integrations/#community-nodes)
[Changee Notification REST API](https://learn.microsoft.com/en-us/graph/api/resources/subscription?view=graph-rest-beta)
* [Change Notification Decryption logic](https://learn.microsoft.com/en-us/graph/change-notifications-with-resource-data?tabs=csharp#decrypting-resource-data-from-change-notifications)
