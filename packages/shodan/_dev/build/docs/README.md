# Shodan Integration

The Shodan integration shows what the internet sees of your public IP addresses: open ports, product and version
banners, and vulnerabilities that Shodan associates with them, from the [Shodan host API](https://developer.shodan.io/api).
Each interval takes a snapshot (`event.kind: state`) with one document per exposed service.

## What you can do with it

- See which services and versions of your public IP addresses are exposed on the internet.
- Track vulnerabilities Shodan associates with your exposed services.
- Detect newly opened ports between two snapshots.

## Data streams

- **`host`**: One document per service Shodan found on each configured IP address.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Copy your API key from https://account.shodan.io.
2. List your public IP addresses in **IP addresses** (one per line). Host lookups do not consume query credits.
3. The Shodan API only accepts the key as a query parameter: keep **Enable request tracing** off outside debugging, since traces contain request URLs.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Shodan** and select it.
3. Click **Add Shodan**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Host exposure

One document per service Shodan found on each configured IP address.

{{event "host"}}

{{fields "host"}}
