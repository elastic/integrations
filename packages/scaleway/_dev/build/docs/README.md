# Scaleway Integration

The Scaleway integration collects the **audit log** of a Scaleway organization: who called which API on IAM, secrets, keys, instances and the other products, from the [Scaleway API](https://www.scaleway.com/en/developers/api/audit-trail/). It reads the API events; the sign-ins to the console are in another endpoint that this version does not read.

## What you can do with it

- Alert on new API keys and on changes to IAM policies.
- See who read or deleted a secret or an encryption key.
- Find API calls refused to a user or an application.

## Data streams

- **`audit`**: Audit log of a Scaleway organization: who called which API on IAM, secrets, keys, instances and the other products.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Scaleway console, create an IAM application with the permission set `AuditTrailReadOnly` on the organization.
2. Create an API key for it and copy the secret key.
3. Fill in the secret key, the identifier of the organization and the region. Events are kept in the region where they happen: add the integration once per region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Scaleway** and select it.
3. Click **Add Scaleway**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Scaleway organization: who called which API on IAM, secrets, keys, instances and the other products.

{{event "audit"}}

{{fields "audit"}}
