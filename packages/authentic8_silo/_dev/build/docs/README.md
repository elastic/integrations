# Authentic8 Silo Integration

The Authentic8 Silo integration collects the logs of [Silo for Safe Access and Silo for Research](https://www.authentic8.com/)
through the [Log Extract API](https://support.authentic8.com/support/solutions/articles/16000027682): Silo sign-ins (`AUTH`), sessions,
visited URLs, downloads and uploads (with SHA-256 hashes), blocked URLs, egress location changes and Silo Admin changes (`ADMIN_AUDIT`).
Silo isolates risky browsing in the cloud, so these logs are the only record of what analysts and users did there. Logs are kept 90
days by Authentic8; the integration tracks the API sequence number so restarts do not lose or duplicate records. Only clear-text logs
are supported (not the `ENC` encrypted log type).

## What you can do with it

- Audit isolated browsing: sessions, URLs, downloads and uploads.
- Track file hashes downloaded through Silo.
- Monitor Silo sign-ins and admin policy changes.

## Data streams

- **`log`**: All clear-text Silo log types.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Ask your Silo administrator to request a **Log Extract API token** from Authentic8 Support.
2. Note the exact name of your Silo organization.
3. The integration calls `POST https://extapi.authentic8.com/api/` with the `setauth` and `extractlog` commands (TLS 1.2).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Authentic8 Silo** and select it.
3. Click **Add Authentic8 Silo**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

All clear-text Silo log types.

{{event "log"}}

{{fields "log"}}
