# OneLogin Integration

The OneLogin integration collects identity and access events (logins, MFA, administration, app access) from the
[OneLogin Events API v2](https://developers.onelogin.com/api-docs/2/events/list-events) so that you can search, alert on and
investigate them in Elastic Security.

## What you can do with it

- Detect brute force and impossible-travel sign-ins using OneLogin risk scores and source IPs.
- Audit privileged changes: role assignments, app access grants and MFA resets.
- Correlate OneLogin identities with endpoint and network activity in Elastic Security.

## Data streams

- **`event`**: Collects all OneLogin events (authentication, MFA, user and app administration).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

### Create OneLogin API credentials

1. Sign in to OneLogin as an account owner or administrator.
2. Go to **Developers > API Credentials** and click **New Credential**.
3. Name it (for example `elastic-agent`) and select **Read all** scope.
4. Copy the **Client ID** and **Client Secret**.
5. Note your API URL: `https://<subdomain>.onelogin.com`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **OneLogin** and select it.
3. Click **Add OneLogin**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Events

Collects all OneLogin events (authentication, MFA, user and app administration).

{{event "event"}}

{{fields "event"}}
