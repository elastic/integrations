# FusionAuth Integration

The FusionAuth integration collects the **login records** and the **audit log** of administrator actions from the [FusionAuth API](https://fusionauth.io/docs/apis/).

## What you can do with it

- Detect one address that signs in to many accounts.
- Audit administrator changes to tenants, applications and keys.
- Correlate customer logins with application and network events.

## Data streams

- **`audit`**: Actions of administrators and API keys.
- **`login`**: Login records of the applications.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In FusionAuth go to **Settings > API Keys**.
2. Create a global key (no tenant) limited to **GET** on `/api/system/audit-log/search` and `/api/system/login-record/search`.
3. Fill in the URL of the instance and the key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **FusionAuth** and select it.
3. Click **Add FusionAuth**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit log

Actions of administrators and API keys.

{{event "audit"}}

{{fields "audit"}}

### Login records

Login records of the applications.

{{event "login"}}

{{fields "login"}}
