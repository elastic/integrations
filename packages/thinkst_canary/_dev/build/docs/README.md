# Thinkst Canary Integration

The Thinkst Canary integration collects incidents raised by Canary devices and Canarytokens from the
[Canary Console API](https://docs.canary.tools/incidents/queries.html). Canary incidents are high-fidelity signals of an
attacker interacting with a decoy, so they are indexed as alerts (`event.kind: alert`).

## What you can do with it

- Get high-fidelity alerts as soon as someone touches a Canary or a Canarytoken.
- Pivot from the attacker's source IP to every other event in Elastic.
- Track incident volume per decoy and per network segment.

## Data streams

- **`incident`**: Incidents from Canary devices and Canarytokens.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Canary Console go to **Settings > API** and enable the API.
2. Copy the **auth token** and the console URL (`https://<id>.canary.tools`).
3. The integration reads incidents only and keeps the newest `updated_id` as its cursor, so restarts do not duplicate incidents.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Thinkst Canary** and select it.
3. Click **Add Thinkst Canary**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Incidents

Incidents from Canary devices and Canarytokens.

{{event "incident"}}

{{fields "incident"}}
