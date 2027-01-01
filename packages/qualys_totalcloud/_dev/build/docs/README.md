# Qualys TotalCloud CSPM Integration

The Qualys TotalCloud integration collects **cloud security posture (CSPM) control evaluations** from the
[Qualys TotalCloud API](https://docs.qualys.com/en/tc/api/): for each AWS, Azure and GCP resource, which control (for example *S3 bucket
publicly accessible*) passed or failed, with criticality, account, region and the policies (CIS, PCI DSS...) it belongs to. Elastic already
ships Qualys VMDR, WAS and GAV integrations; this package adds the missing cloud posture data. Each run is a snapshot
(`event.kind: state`), ready for posture dashboards and for alerting on new high-criticality failures.

## What you can do with it

- Track failed cloud posture controls across AWS, Azure and GCP.
- Alert on new high-criticality misconfigurations.
- Report compliance per benchmark (CIS, PCI DSS) and per account.

## Data streams

- **`evaluation`**: Snapshot of TotalCloud control evaluations per resource.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Use a Qualys user with the **TotalCloud** module and API access.
2. Find the API gateway URL of your platform in **Help > About** (for example `https://gateway.qg2.apps.qualys.eu`).
3. Select the cloud providers to collect and, optionally, a Qualys filter query (default: failed evaluations only).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Qualys TotalCloud CSPM** and select it.
3. Click **Add Qualys TotalCloud CSPM**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Control evaluations

Snapshot of TotalCloud control evaluations per resource.

{{event "evaluation"}}

{{fields "evaluation"}}
