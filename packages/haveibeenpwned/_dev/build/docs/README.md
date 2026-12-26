# Have I Been Pwned Integration

The Have I Been Pwned (HIBP) integration tells you which accounts of your verified domains appear in known data
breaches, through the [HIBP API v3](https://haveibeenpwned.com/API/v3) domain search, and keeps the breach catalog up to date so
breach details (date, data classes, size) can be joined in Kibana or used for enrichment.

## What you can do with it

- Find which employee accounts appear in public data breaches.
- Trigger password resets or MFA reviews for exposed accounts.
- Enrich investigations with breach dates and exposed data classes.

## Data streams

- **`domain_breach`**: One document per breached account and breach for each verified domain. The document ID is derived from the address and the breach name, so re-runs do not duplicate them.
- **`breach`**: New and updated breaches of the public HIBP catalog.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Buy an API key at https://haveibeenpwned.com/API/Key with a plan that covers the size of your domains.
2. Verify each domain in the [HIBP domain search dashboard](https://haveibeenpwned.com/DomainSearch).
3. List the verified domains in the **Domains** setting. Domains are queried one per request to respect the rate limit of your plan.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Have I Been Pwned** and select it.
3. Click **Add Have I Been Pwned**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Domain breaches

One document per breached account and breach for each verified domain. The document ID is derived from the address and the breach name, so re-runs do not duplicate them.

{{event "domain_breach"}}

{{fields "domain_breach"}}

### Breach catalog

New and updated breaches of the public HIBP catalog.

{{event "breach"}}

{{fields "breach"}}
