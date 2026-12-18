# DarkEye Integration

The DarkEye integration collects exposure records about your own domains and email addresses from two DarkEye products, [HaveIBeenRansom](https://haveibeenransom.com) and [Breach House](https://breach.house), into Elasticsearch. A record says that a domain or an email address appears in a ransomware leak site post, a data breach, a leak or stealer logs.

## Overview

### Compatibility

This integration uses the HaveIBeenRansom API (documented at [https://haveibeenransom.com/howapi](https://haveibeenransom.com/howapi)) and the Breach House API (documented at [https://breach.house/docs](https://breach.house/docs)).

### How it works

You give the integration a watchlist of domains and email addresses. On every poll, Elastic Agent looks up each entry with the CEL input:

- in HaveIBeenRansom, when a HaveIBeenRansom API key is set, with `GET /api/metadata/domain/<domain>` or `GET /api/metadata/email/<email>`, following the result pages up to **HaveIBeenRansom Maximum Pages**;
- in Breach House, when a Breach House API key is set, with `GET /api/v1/search`. The Breach House search is free text, so the integration keeps only the records about the exact domain (or one of its subdomains) or the exact email address.

Each product has its own API key, which is only sent to that product. Set one key or both. The ingest pipeline maps every record to the `darkeye.*` fields, including the product (`darkeye.product`) and the kind of exposure (`darkeye.category`). It also gives each record a stable document ID, so a record found again on the next poll is not indexed twice.

## What data does this integration collect?

The integration collects one data stream, `exposure`. Each document is one record about one watchlist entry, with:

- `darkeye.product`: `haveibeenransom` or `breach_house`.
- `darkeye.category`: `ransomware` (leak site post of a ransomware group), `breach` (data breach), `leak` (other leaks, such as combolists or pastes), `leads` or `stealer` (stealer logs).
- `darkeye.query.type` and `darkeye.query.value`: the watchlist entry that was looked up.
- `darkeye.record.*`: the identifier, title, website, group, country and discovery date of the record, as listed by the product. The integration does not collect the leaked data itself.

### Supported use cases

- Find out when one of your domains or a VIP email address appears on a ransomware leak site, in a breach or in stealer logs.
- Track which ransomware groups have listed your organization, your subsidiaries or your suppliers.
- Add DarkEye exposure records to an investigation next to your other security data in Kibana.

## What do I need to use this integration?

- Elastic Stack: Elasticsearch for storing data and Kibana for viewing it. You can use Elastic Cloud or self-manage the Elastic Stack.
- Elastic Agent with outbound HTTPS access to `haveibeenransom.com`, `breach.house`, or both.
- A HaveIBeenRansom API key, a Breach House API key, or both. Each key comes from your account on that product.

## How do I deploy this integration?

For step-by-step instructions on how to set up an integration, see the [Getting started](https://www.elastic.co/guide/en/welcome-to-elastic/current/getting-started-observability.html) guide.

### Onboard and configure

1. In Kibana, go to **Management > Integrations** and search for **DarkEye**.
2. Click **Add DarkEye**.
3. Enter a **HaveIBeenRansom API Key**, a **Breach House API Key**, or both. A product without a key is skipped.
4. Add the domains and email addresses to look up to **Watchlist**, one per entry.
5. Adjust **Interval** if needed. Every poll looks up the whole watchlist, and each lookup uses API requests from your plan.
6. Save the integration and add it to an agent policy.

Advanced settings hold the HaveIBeenRansom and Breach House URLs, **HaveIBeenRansom Maximum Pages** (`5` by default), proxy and SSL options, and the request tracer.

### Validation

1. Check that the Elastic Agent reports a healthy status in Fleet.
2. Within one polling interval, documents appear in `logs-darkeye.exposure-*` in Discover. A watchlist without any records produces no documents.

## Troubleshooting

- Documents with `error.message` and no `darkeye.*` fields report a failed lookup:
  - `HTTP 401` or `HTTP 403`: the API key of that product is missing, invalid or not allowed on your plan.
  - `HTTP 429`: the rate or daily limit of your plan was reached. Increase **Interval** or shorten the watchlist.
  - `unexpected response`: the product answered with a body the integration does not recognize.
  - `watchlist entry is not a domain or an email address`: fix or remove that entry.
- Documents with `event.kind: pipeline_error` carry the cause in `error.message`. Enable **Preserve original event** to keep the raw record in `event.original`.

## Reference

### Exposure

{{fields "exposure"}}

{{event "exposure"}}
