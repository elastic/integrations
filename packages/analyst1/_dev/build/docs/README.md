# Analyst1 Integration

The Analyst1 integration collects the threat indicators that analysts **task to a sensor** in
[Analyst1](https://analyst1.com/). A sensor represents a detection system; tasking it is how Analyst1 decides which IP addresses,
domains, URLs and file hashes must be watched for. Each interval the integration reads the sensor's current taskings and indexes one
document per indicator in `threat.indicator.*`, so Elastic Security indicator match rules can alert when the indicators appear in your
logs. Removing an indicator from the sensor stops it from being refreshed; set the index lifecycle (or the indicator match rule look-back)
to match.

## What you can do with it

- Detect the indicators tasked by your analysts with indicator match rules.
- Keep one curated threat feed per Elastic deployment (Analyst1 sensor).
- Enrich investigations with Analyst1 indicator references.

## Data streams

- **`indicator`**: Indicators currently tasked to the Analyst1 sensor.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Analyst1 create (or reuse) a **sensor** for Elastic and task the indicators you want to detect on it. Note its ID.
2. Create an **OAuth client** (client ID and secret) for API v1.1.
3. Use the base URL of your Analyst1 instance.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Analyst1** and select it.
3. Click **Add Analyst1**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Indicators

Indicators currently tasked to the Analyst1 sensor.

{{event "indicator"}}

{{fields "indicator"}}
