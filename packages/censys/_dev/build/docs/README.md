# Censys Attack Surface Management Integration

The Censys Attack Surface Management integration collects **risk events** from the Censys ASM API: each time a risk
is opened or closed on an internet-facing asset you own (exposed remote access, expired certificate, vulnerable software…).
External exposures are the entry point of many intrusions; having them in Elastic lets you check whether an exposed host was
attacked and prioritise remediation with the rest of your security data.

## What you can do with it

- Follow risks opened and closed on your internet-facing assets.
- Check whether an exposed host was targeted, using the rest of your logs.
- Prioritise external exposures by severity and asset.

## Data streams

- **`risk_event`**: Risk opened and closed on your attack surface.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Censys ASM (app.censys.io) with API access (ASM Advanced or Enterprise). The new Censys Platform API (`api.platform.censys.io`, v3) is not covered yet.

## Setup

1. Sign in to the Censys ASM console and open **Integrations**.
2. Copy the **API Key**.
3. Leave the API URL at `https://app.censys.io/api` unless Censys gave you another endpoint.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Censys Attack Surface Management** and select it.
3. Click **Add Censys Attack Surface Management**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Risk events

Risk opened and closed on your attack surface.

{{event "risk_event"}}

{{fields "risk_event"}}
