{{- generatedHeader }}
# DocuSign Integration for Elastic

## Overview

The DocuSign integration for Elastic collects security events from DocuSign Monitor, and inventories of DocuSign accounts and users, through the DocuSign APIs.

### Compatibility

This integration uses the DocuSign Monitor API v1, the DocuSign Admin API v2 and the DocuSign eSignature REST API v2.1. It needs Elastic Agent 9.5.8 or later, but not 9.6.0, because it authenticates with the JWT support of the CEL input.

### How it works

Elastic Agent signs a JWT with the private key of a DocuSign app, exchanges it for an access token that impersonates a DocuSign administrator (the OAuth JWT Grant), and polls the DocuSign APIs:

- The `monitor` data stream reads the DocuSign Monitor event stream. It keeps its position in the stream, so it resumes where it stopped after a restart.
- The `users` data stream lists the users of every account the impersonated user can access.
- The `accounts` data stream lists the accounts of the organizations the impersonated user administers.

## What data does this integration collect?

The DocuSign integration collects the following types of data:

- `monitor`: DocuSign Monitor events, such as logins, lockouts, user setting changes, envelope and document activity, and Monitor alerts.
- `users`: the users of each DocuSign account, with their status, administrator flag and permission profile.
- `accounts`: the DocuSign accounts of the organization, with the organization's reserved domains and identity providers.

### Supported use cases

- Detect and investigate suspicious activity in DocuSign, such as repeated failed logins, lockouts, changes to two-factor authentication or recovery settings, and bulk document downloads.
- Review the alerts raised by DocuSign Monitor alongside other security data.
- Keep an up-to-date list of DocuSign accounts, users and administrators, and use it to give context to Monitor events.

## What do I need to use this integration?

- A DocuSign plan that includes DocuSign Monitor with Monitor API access. The free Monitor edition does not include the Monitor API. DocuSign developer (demo) accounts can use the Monitor API for testing.
- A DocuSign user who is an organization administrator or a security reports administrator of exactly one DocuSign organization. The Monitor API returns `403 Forbidden` for users who administer more than one organization.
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

   For a developer account, use `account-d.docusign.com` instead of `account.docusign.com`. The `organization_read` scope is needed only by the `accounts` data stream.
6. Note the ID of your DocuSign organization. You can find it in DocuSign Admin. When the `accounts` data stream runs, it also records the organization ID in `organization.id`.

#### Vendor resources

- [Monitor API: authentication](https://developers.docusign.com/docs/monitor-api/monitor101/auth/)
- [Monitor API: get monitoring data](https://developers.docusign.com/docs/monitor-api/how-to/get-monitoring-data/)
- [How to get an access token with JWT Grant](https://developers.docusign.com/platform/auth/jwt-get-token/)

### Set up steps in Kibana

1. In Kibana, go to **Management** > **Integrations** and search for **DocuSign**.
2. Select **Add DocuSign**.
3. Configure the integration:
   - **Environment**: **Production**, or **Developer (demo)** for a DocuSign developer account. It selects the DocuSign hosts the integration connects to.
   - **Integration Key**: the integration key of the app.
   - **User ID**: the user ID of the administrator who granted consent.
   - **Private Key**: the RSA private key of the app, as a PEM block.
4. Turn the data streams you want on or off, and adjust their settings:
   - `monitor`: off by default, because it needs an organization. Turn it on and set **Organization ID**, the ID of the DocuSign organization whose Monitor events are collected. **Interval** (default `5m`). DocuSign asks clients not to poll the Monitor API more than once a minute. **Initial Interval** (default `24h`) is how far back the first run reads; the earliest Monitor data is from 1 January 2021. **Batch Size** (default and maximum `2000`) is the number of events requested in each call.
   - `users`: **Interval** (default `24h`). Each run lists all users again. **Batch Size** (default and maximum `100`).
   - `accounts`: **Interval** (default `24h`). Each run lists all accounts again.

   Keep the `users` and `accounts` intervals at `24h` or less. Refer to [Current users and accounts](#current-users-and-accounts).
5. Save the integration.

### Validation

1. In Kibana, go to **Discover**.
2. Select the `logs-*` data view and filter on `data_stream.dataset : "docusign.monitor"`, `"docusign.users"` or `"docusign.accounts"`.
3. Check that documents arrive. Monitor events can reach the Monitor API up to five minutes after they happen, and the first `users` and `accounts` documents appear after the first collection run. For `users` and `accounts`, the `logs-*` data view also matches the indices of the latest transforms; add `labels.is_transform_source : "true"` to the filter to see only the collected documents. Monitor documents do not have this field, so do not add it when you look at `docusign.monitor`.
4. A few minutes after the first `users` and `accounts` run, check that `logs-docusign_latest.users` and `logs-docusign_latest.accounts` have documents.

## Troubleshooting

For help with Elastic ingest tools, check [Common problems](https://www.elastic.co/docs/troubleshoot/ingest/fleet/common-problems).

- A data stream reports `the DocuSign integration needs Elastic Agent 9.5.8 or later, but not 9.6.0`: the agent is too old to authenticate to DocuSign, and the integration makes no requests. Upgrade the agent. Fleet does not prevent older agents from running the integration.
- The integration fails to start with a token error such as `invalid_grant` or `consent_required`: check that the administrator has granted consent to the app for all three scopes, and that **Environment**, **Integration Key**, **User ID** and **Private Key** belong to the same DocuSign environment and app.
- The `monitor` data stream reports `403 Forbidden`: the impersonated user must be an organization administrator or security reports administrator of exactly one organization, and the account's plan must include the Monitor API.
- The `accounts` data stream reports `401` or `403` while the other data streams work: the consent probably does not include the `organization_read` scope. Grant consent again with the URL in the set up steps.
- The `users` data stream reports an error for one account: the impersonated user may be a member of an account it cannot list users in. Users of the other accounts are still collected.
- The request tracer (**Enable request tracing**) writes the requests and responses of the token exchange, including tokens, to the agent's logs. Turn it on only while debugging.

## Performance and scaling

Each `users` and `accounts` run lists every user or account again. The ingest pipelines set the document ID from the content of each record and the UTC day it was collected, so an unchanged user or account is stored once a day, repeated runs and agent restarts within the same day do not store it again, and a changed one is stored as a new document. On self-managed and Elastic Cloud Hosted deployments, the ILM policies of the `users` and `accounts` data streams roll an index over after 7 days and delete it 23 days after that, so documents are kept for 23 to 30 days. On Elastic Cloud Serverless, the data stream lifecycle keeps them for 30 days. The data streams therefore hold up to about 30 documents for each user in each account and for each account. To keep them for longer, edit the `logs-docusign.users-default_policy` and `logs-docusign.accounts-default_policy` ILM policies, or the data stream lifecycle on Serverless.

The latest transforms keep one document for each user in each account and for each account. Size the cluster for the source data streams plus these destination indices. Refer to [Current users and accounts](#current-users-and-accounts).

### Current users and accounts

The `users` and `accounts` data streams hold one document for each user or account for each day it was collected, so counting documents in them over more than a day counts each user or account several times. The integration installs two latest transforms that keep the current state:

| Transform | Source | Destination alias | Key |
|---|---|---|---|
| `latest_users` | `logs-docusign.users-*` | `logs-docusign_latest.users` | `data_stream.namespace`, `docusign.users.account.id`, `user.id` |
| `latest_accounts` | `logs-docusign.accounts-*` | `logs-docusign_latest.accounts` | `data_stream.namespace`, `docusign.accounts.account.id` |

Each destination holds the most recently collected document for each key. A user who belongs to several accounts has one document for each account. When a user or account changes, the transform replaces its document. Use the aliases to count users, administrators or accounts. The `@timestamp` of each destination document is the time the user or account was last collected, so a time range of the last 3 days, or no time filter, on the aliases shows all current users and accounts. Narrower time ranges miss users and accounts until the next run.

The destination indices use the `lookup` index mode, so you can use them in an ES|QL [`LOOKUP JOIN`](https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join), for example to add a user's administrator flag or status to Monitor events. A user who belongs to several accounts matches one document for each account, so join on the account ID as well as the user ID. Lookup indices have a single shard.

The Monitor dashboards use these lookups to show user names, email addresses, account names and the administrator flag. Run the `users` and `accounts` data streams in the same namespace as `monitor`, or those columns are empty.

Each transform removes a user or account whose newest document is more than 3 days old. It does this only when it completes a checkpoint, and a checkpoint needs new documents with `event.kind: asset` in `logs-docusign.users-*` or `logs-docusign.accounts-*` (the one its transform reads), from this integration policy or from another DocuSign integration policy. While collection works, users and accounts that are deleted in DocuSign drop out of the destinations about 3 days after they were last collected. A failed run writes only an error document, which the transform does not read, so it starts no checkpoint. While collection fails or is stopped, the destination keeps the users or accounts it has however old they are. The exception is when another DocuSign integration policy is still collecting: its checkpoints then remove this policy's users and accounts once they are more than 3 days old. The same happens to the users of one DocuSign account when collection fails for that account for more than about 2 days while the other accounts are still collected. Check the newest `@timestamp` on the alias when the inventory looks stale. Keep the `users` and `accounts` intervals at `24h` or less, and fix collection failures within 2 days.

The transforms read documents that have `event.kind: asset`, so collection errors and documents that failed in the ingest pipeline are not included. They do not read the cold or frozen data tiers.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used

{{ inputDocs }}

### API usage

These APIs are used with this integration:

- `monitor`: [Monitor API stream](https://developers.docusign.com/docs/monitor-api/reference/monitor/dataset/stream/) (`GET /v1/organizations/{organizationId}/stream`).
- `users`: OAuth user info (`GET /oauth/userinfo`, described in [How to get an access token with JWT Grant](https://developers.docusign.com/platform/auth/jwt-get-token/)) to find the accounts and their base URIs, and [eSignature Users: list](https://developers.docusign.com/docs/esign-rest-api/reference/users/users/list/) (`GET /restapi/v2.1/accounts/{accountId}/users`).
- `accounts`: [Admin API Organizations: getOrganizations](https://developers.docusign.com/docs/admin-api/reference/organization/organization/getorganizations/) (`GET /Management/v2/organizations`).

### Vendor documentation links

- [DocuSign Monitor API](https://developers.docusign.com/docs/monitor-api/)
- [DocuSign Admin API](https://developers.docusign.com/docs/admin-api/)
- [DocuSign eSignature REST API](https://developers.docusign.com/docs/esign-rest-api/)

### Data streams

#### monitor

The `monitor` data stream provides DocuSign Monitor events, including Monitor alerts.

{{ fields "monitor" }}

{{ event "monitor" }}

#### users

The `users` data stream provides an inventory of DocuSign users, one document for each user in each account.

{{ fields "users" }}

{{ event "users" }}

#### accounts

The `accounts` data stream provides an inventory of DocuSign accounts, one document for each account, with the details of its organization.

{{ fields "accounts" }}

{{ event "accounts" }}

{{ ilm }}

{{ transform }}
