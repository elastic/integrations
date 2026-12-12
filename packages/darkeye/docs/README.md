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

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| darkeye.category | Kind of exposure, one of `ransomware`, `breach`, `leak`, `leads` or `stealer`. | keyword |
| darkeye.product | DarkEye product that returned the record, `haveibeenransom` or `breach_house`. | keyword |
| darkeye.query.type | Type of the watchlist entry that was looked up, `domain` or `email`. | keyword |
| darkeye.query.value | Watchlist entry that was looked up, in lower case. | keyword |
| darkeye.record.country | Country of the affected organization, as listed by the product. | keyword |
| darkeye.record.discovered | Date the product discovered the record. | date |
| darkeye.record.group | Name of the ransomware or extortion group that published the record. | keyword |
| darkeye.record.id | Identifier of the record in the product. | keyword |
| darkeye.record.leak_type | Leak type given by HaveIBeenRansom, for example `ransomware_leak` or `traditional_breach`. | keyword |
| darkeye.record.title | Title of the leak site post or name of the breach or leak. | keyword |
| darkeye.record.website | Website of the affected organization, as listed by the product. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of Filebeat input. | keyword |


An example event for `exposure` looks as following:

```json
{
    "@timestamp": "2026-11-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "5b2f8c1e-7d4a-4e9b-a3c6-0f1e2d3c4b5a",
        "id": "9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f",
        "name": "elastic-agent-41275",
        "type": "filebeat",
        "version": "9.5.7"
    },
    "darkeye": {
        "category": "ransomware",
        "product": "haveibeenransom",
        "query": {
            "type": "domain",
            "value": "example.com"
        },
        "record": {
            "country": "US",
            "discovered": "2026-11-01T10:00:00.000Z",
            "group": "akira",
            "id": "1001",
            "leak_type": "ransomware_leak",
            "title": "Example Corp",
            "website": "example.com"
        }
    },
    "data_stream": {
        "dataset": "darkeye.exposure",
        "namespace": "41275",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f",
        "snapshot": false,
        "version": "9.5.7"
    },
    "event": {
        "agent_id_status": "verified",
        "dataset": "darkeye.exposure",
        "id": "1001",
        "ingested": "2026-12-05T03:20:11Z",
        "kind": "alert",
        "module": "darkeye",
        "original": "{\"category\":\"ransomware\",\"country\":\"US\",\"discovered\":\"2026-11-01 10:00:00\",\"group\":\"akira\",\"id\":\"1001\",\"leak_type\":\"ransomware_leak\",\"product\":\"haveibeenransom\",\"query\":{\"type\":\"domain\",\"value\":\"example.com\"},\"title\":\"Example Corp\",\"website\":\"example.com\"}"
    },
    "input": {
        "type": "cel"
    },
    "observer": {
        "product": "HaveIBeenRansom",
        "vendor": "DarkEye"
    },
    "related": {
        "hosts": [
            "example.com"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "darkeye-exposure"
    ],
    "threat": {
        "group": {
            "name": "akira"
        }
    }
}
```
