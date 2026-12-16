{{- generatedHeader }}
# DocuSign Integration for Elastic

## Overview

The DocuSign integration for Elastic collects an inventory of DocuSign accounts through the DocuSign Admin API.

### Compatibility

This integration uses the DocuSign Admin API v2. It needs Elastic Agent 9.5.8 or later, but not 9.6.0, because it authenticates with the JWT support of the CEL input.

### How it works

Elastic Agent signs a JWT with the private key of a DocuSign app, exchanges it for an access token that impersonates a DocuSign administrator (the OAuth JWT Grant), and polls the DocuSign Admin API. The `accounts` data stream lists the accounts of the organizations the impersonated user administers.

## What data does this integration collect?

The DocuSign integration collects the following types of data:

- `accounts`: the DocuSign accounts of the organization, with the organization's reserved domains and identity providers.

### Supported use cases

- Keep an up-to-date list of DocuSign accounts, with the reserved domains and identity providers of their organization.

## What do I need to use this integration?

- A DocuSign organization, and a DocuSign user who is an administrator of it.
- A DocuSign app (integration key) with an RSA key pair, which the user above has granted consent to.
- Elastic Agent 9.5.8 or later, but not 9.6.0.

## How do I deploy this integration?

This integration supports both Elastic Managed and Agent-based installations.

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

### Set up steps in DocuSign

1. In DocuSign, open **Settings** > **Apps and Keys** and create an app. Note its **Integration Key**.
2. In the app's settings, under **Authentication**, generate an RSA key pair and save the private key. DocuSign shows the private key only once.
3. Add a redirect URI to the app. It is used only for the consent step below.
4. Note the **User ID** of the administrator the integration will impersonate. It is shown on the **Apps and Keys** page of that user.
5. As that administrator, grant consent to the app by opening this URL in a browser, with your integration key and redirect URI filled in:

   ```
   https://account.docusign.com/oauth/auth?response_type=code&scope=signature%20impersonation%20organization_read&client_id=<INTEGRATION_KEY>&redirect_uri=<REDIRECT_URI>
   ```

   For a developer account, use `account-d.docusign.com` instead of `account.docusign.com`.

#### Vendor resources

- [How to get an access token with JWT Grant](https://developers.docusign.com/platform/auth/jwt-get-token/)

### Set up steps in Kibana

1. In Kibana, go to **Management** > **Integrations** and search for **DocuSign**.
2. Select **Add DocuSign**.
3. Configure the integration:
   - **Environment**: **Production**, or **Developer (demo)** for a DocuSign developer account. It selects the DocuSign hosts the integration connects to.
   - **Integration Key**: the integration key of the app.
   - **User ID**: the user ID of the administrator who granted consent.
   - **Private Key**: the RSA private key of the app, as a PEM block.
4. Adjust the `accounts` data stream settings: **Interval** (default `24h`). Each run lists all accounts again. Keep the interval at `24h` or less. Refer to [Current accounts](#current-accounts).
5. Save the integration.

### Validation

1. In Kibana, go to **Discover**.
2. Select the `logs-*` data view and filter on `data_stream.dataset : "docusign.accounts"`.
3. Check that documents arrive. The first documents appear after the first collection run. The `logs-*` data view also matches the index of the latest transform; add `labels.is_transform_source : "true"` to the filter to see only the collected documents.
4. A few minutes after the first run, check that `logs-docusign_latest.accounts` has documents.

## Troubleshooting

For help with Elastic ingest tools, check [Common problems](https://www.elastic.co/docs/troubleshoot/ingest/fleet/common-problems).

- A data stream reports `the DocuSign integration needs Elastic Agent 9.5.8 or later, but not 9.6.0`: the agent is too old to authenticate to DocuSign, and the integration makes no requests. Upgrade the agent. Fleet does not prevent older agents from running the integration.
- The integration fails to start with a token error such as `invalid_grant` or `consent_required`: check that the administrator has granted consent to the app for all three scopes, and that **Environment**, **Integration Key**, **User ID** and **Private Key** belong to the same DocuSign environment and app.
- The `accounts` data stream reports `401` or `403`: the consent probably does not include the `organization_read` scope, or the impersonated user is not an organization administrator. Grant consent again with the URL in the set up steps.
- The request tracer (**Enable request tracing**) writes the requests and responses of the token exchange, including tokens, to the agent's logs. Turn it on only while debugging.

## Performance and scaling

Each `accounts` run lists every account again. The ingest pipeline sets the document ID from the content of each record and the UTC day it was collected, so an unchanged account is stored once a day, repeated runs and agent restarts within the same day do not store it again, and a changed one is stored as a new document. On self-managed and Elastic Cloud Hosted deployments, the ILM policy of the `accounts` data stream rolls an index over after 7 days and deletes it 23 days after that, so documents are kept for 23 to 30 days. On Elastic Cloud Serverless, the data stream lifecycle keeps them for 30 days. The data stream therefore holds up to about 30 documents for each account. To keep them for longer, edit the `logs-docusign.accounts-default_policy` ILM policy, or the data stream lifecycle on Serverless.

The latest transform keeps one document for each account. Size the cluster for the source data stream plus this destination index. Refer to [Current accounts](#current-accounts).

### Current accounts

The `accounts` data stream holds one document for each account for each day it was collected, so counting documents in it over more than a day counts each account several times. The integration installs a latest transform that keeps the current state:

| Transform | Source | Destination alias | Key |
|---|---|---|---|
| `latest_accounts` | `logs-docusign.accounts-*` | `logs-docusign_latest.accounts` | `data_stream.namespace`, `docusign.accounts.account.id` |

The destination holds the most recently collected document for each key. When an account changes, the transform replaces its document. Use the alias to count accounts. The `@timestamp` of each destination document is the time the account was last collected, so a time range of the last 3 days, or no time filter, on the alias shows all current accounts. Narrower time ranges miss accounts until the next run.

The destination index uses the `lookup` index mode, so you can use it in an ES|QL [`LOOKUP JOIN`](https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join). Lookup indices have a single shard.

The transform removes an account whose newest document is more than 3 days old. It does this only when it completes a checkpoint, and a checkpoint needs new account documents in `logs-docusign.accounts-*`, from this integration policy or from another DocuSign integration policy. While collection works, accounts that are deleted in DocuSign drop out of the destination about 3 days after they were last collected. While collection fails or is stopped, no account documents are written and no checkpoint starts, so the destination keeps the policy's accounts however old they are. The exception is when another DocuSign integration policy is still collecting: its checkpoints then remove this policy's accounts once they are more than 3 days old. Check the newest `@timestamp` on the alias when the inventory looks stale. Keep the interval at `24h` or less, and fix collection failures within 2 days.

The transform reads documents that have `event.kind: asset`, so collection errors and documents that failed in the ingest pipeline are not included. It does not read the cold or frozen data tiers.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used

{{ inputDocs }}

### API usage

These APIs are used with this integration:

- `accounts`: [Admin API Organizations: getOrganizations](https://developers.docusign.com/docs/admin-api/reference/organization/organization/getorganizations/) (`GET /Management/v2/organizations`).

### Vendor documentation links

- [DocuSign Admin API](https://developers.docusign.com/docs/admin-api/)

### Data streams

#### accounts

The `accounts` data stream provides an inventory of DocuSign accounts, one document for each account, with the details of its organization.

{{ fields "accounts" }}

{{ event "accounts" }}

{{ ilm }}

{{ transform }}
