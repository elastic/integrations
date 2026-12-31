# Customer.io Integration

The Customer.io integration collects the **audit log** of a Customer.io account: sign-ins, failed sign-ins, team members, roles, API keys and single sign-on settings, from the [Customer.io API](https://docs.customer.io/accounts/audit-logs/). It reads the log of the account, not the log of each workspace. The program adds the email address of the person, which Customer.io gives in the same answer.

## What you can do with it

- Detect password guessing against the team.
- Audit new team members, roles and API keys.
- Alert when single sign-on settings change.

## Data streams

- **`audit`**: Audit log of a Customer.io account: sign-ins, failed sign-ins, team members, roles, API keys and single sign-on settings.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. As an **Account Admin**, open **Account Settings > API Credentials** in Customer.io and click **Create API key**.
2. Choose **Private API key**, tick **Limit this key to audit logs**, and create it.
3. Paste the key in the field below, and choose the URL of your region. The key works only while the person who created it is an account administrator.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Customer.io** and select it.
3. Click **Add Customer.io**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Customer.io account: sign-ins, failed sign-ins, team members, roles, API keys and single sign-on settings.

{{event "audit"}}

{{fields "audit"}}
