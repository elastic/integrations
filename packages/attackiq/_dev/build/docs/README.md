# AttackIQ Integration

The AttackIQ integration collects the results of breach and attack simulation scenarios from the
[AttackIQ Platform API](https://help.attackiq.com/hc/en-us/categories/api): which MITRE ATT&CK technique was emulated on which asset,
and whether it was prevented or detected. In Elastic, each simulated technique can be lined up with the alerts your detection rules
raised (or did not raise) on the same host at the same time, which turns simulation results into a measurable detection-coverage
gap list.

## What you can do with it

- Measure which emulated ATT&CK techniques were prevented or detected.
- Line up simulation results with the alerts your rules raised on the same host.
- Build a detection-coverage gap list per technique.

## Data streams

- **`result`**: Results of AttackIQ scenarios run on assets.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to AttackIQ and open the user menu, then **API token** (or ask an administrator to issue one).
2. Use your platform URL (`https://<company>.attackiq.com` or the Flex URL).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **AttackIQ** and select it.
3. Click **Add AttackIQ**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Scenario results

Results of AttackIQ scenarios run on assets.

{{event "result"}}

{{fields "result"}}
