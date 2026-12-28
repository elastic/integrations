# RingCentral Integration

The RingCentral integration collects the **audit trail** of a RingCentral account: who changed which user, extension or company setting, from which address, using the [Audit Trail API](https://developers.ringcentral.com/guide/account/audit-trail).

## What you can do with it

- Audit who changed a user, an extension or a company setting.
- Alert on password and secret changes made by administrators.
- Keep the audit trail beyond the 180 days of RingCentral.

## Data streams

- **`audit`**: Changes made in the RingCentral account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the [RingCentral developer console](https://developers.ringcentral.com/) register a **REST API App** with the **JWT auth flow** and the **Read Audit Trail** permission.
2. Create a JWT credential for an administrator and allow this app to use it.
3. Fill in the client ID, the client secret and the JWT credential.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **RingCentral** and select it.
3. Click **Add RingCentral**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- RingCentral keeps at most 10,000 audit records, or 180 days, and puts this API in its heavy usage plan. Keep an interval of 5 minutes or more.
- An error on `/restapi/oauth/token` means that the client ID, the client secret or the JWT credential is wrong or expired.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit trail

Changes made in the RingCentral account.

{{event "audit"}}

{{fields "audit"}}
