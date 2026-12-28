# n8n-nodes-ms-graph-notification-decrypter

This is an n8n community node. It lets you decrypt resource data from the MS Graph Change Notification Service in your n8n workflows.

[n8n](https://n8n.io/) is a [fair-code licensed](https://docs.n8n.io/n8n-community-license/) workflow automation platform.

[Installation](#installation)
[Operations](#operations)
[Credentials](#credentials)
[Compatibility](#compatibility)
[Resources](#resources)

## Installation

Follow the [installation guide](https://docs.n8n.io/integrations/community-nodes/installation/) in the n8n community nodes documentation.

## Operations
The node has two operations:
1. **Decode** - decode encrypted payload. It also compares the signatures.
2. **Generate Certificate Pair** - generate a private key and a self-signed X.509 public certificate for the graph service (via the node-forge library)

## Credentials

This node requires a private PEM certificate that is linked to the change notification in order to decrypt resource data.

## Compatibility

n8n v2.x and onwards

> [!IMPORTANT]
> The node uses the non-default node-forge library for creating an X.509 certificate.

## Resources

* [n8n community nodes documentation](https://docs.n8n.io/integrations/#community-nodes)
* [Change Notification REST API](https://learn.microsoft.com/en-us/graph/api/resources/subscription?view=graph-rest-beta)
* [Change Notification Decryption logic](https://learn.microsoft.com/en-us/graph/change-notifications-with-resource-data?tabs=csharp#decrypting-resource-data-from-change-notifications)
