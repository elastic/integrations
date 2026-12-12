# ThreatMon Threat Feed Integration for Elastic

## Overview

[ThreatMon](https://threatmon.io/) is a threat intelligence, digital risk protection and external attack surface management platform. This integration reads ThreatMon indicators of compromise (IP addresses, IP:port pairs, domains, URLs, file hashes and C2 servers) from the ThreatMon TAXII 2.1 server and stores them in Elasticsearch in [Elastic Common Schema (ECS)](https://www.elastic.co/docs/reference/ecs) format, so that Elastic Security can match them against your events.

For ThreatMon alarms (digital risk, brand, dark web and attack surface findings), install the **ThreatMon** integration as well.

### Compatibility

- ThreatMon TAXII 2.1 server (`https://ioc.threatmonit.io/taxii/`).
- Elastic Stack 9.4 or later.

### How it works

Elastic Agent runs a [CEL input](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-cel) that, at every interval:

1. Reads each configured TAXII collection, page by page, with `added_after` set to the last checkpoint of that collection minus a short lookback window.
2. Stores the checkpoint of each collection in the agent's registry, so a restart continues where it stopped.
3. Sends each STIX 2.1 indicator through an ingest pipeline that maps it to ECS `threat.indicator.*` fields.

The same indicator can be in several ThreatMon collections, and the lookback window reads some indicators twice. Each version of an indicator gets a deterministic document ID, so it is stored once.

A [transform](https://www.elastic.co/docs/explore-analyze/transforms) keeps the latest version of every indicator in the `logs-ti_threatmon_latest.indicator` index and removes the indicators that expired or that ThreatMon marked inactive. Use this index for indicator match rules. The source data stream keeps a short history (see [Data retention](#data-retention)).

All connections are outbound HTTPS from the agent to `ioc.threatmonit.io` on port 443.

## What data does this integration collect?

The `indicator` data stream collects STIX 2.1 indicators of the following types:

| ThreatMon collection | ECS `threat.indicator.type` | ECS fields |
| --- | --- | --- |
| IP Address Indicators | `ipv4-addr` | `threat.indicator.ip` |
| IP Address Indicators with Ports, C2 Server Indicators | `ipv4-addr` | `threat.indicator.ip`, `threat.indicator.port` |
| Domain Name Indicators | `domain-name` | `threat.indicator.url.domain` |
| URL Indicators | `url` | `threat.indicator.url.*` |
| File Hash Indicators | `file` | `threat.indicator.file.hash.md5`, `sha1`, `sha256`, `sha512` |
| All Threat Indicators | all of the above | |

Wallet addresses that ThreatMon sends as domain names have no ECS indicator type; their value is in `threatmon.indicator.value` and `threatmon.indicator.value_type` is `cryptocurrency-wallet`.

Each indicator also carries the ThreatMon score (`event.risk_score`), severity (`event.severity` and `threatmon.indicator.severity`), confidence, status, sources (`threat.indicator.provider`), categories, labels, ISP (`threat.indicator.as.organization.name`), country (`threat.indicator.geo.country_iso_code`), resolved IP addresses and TLP marking (`threat.indicator.marking.tlp`).

ThreatMon sends some IP addresses, IP:port pairs and URLs as STIX `domain-name` objects. The pipeline classifies them by their value, so they are matched as what they are.

### Supported use cases

- Detect connections to known malicious IP addresses and URLs, and known malicious files, with the Elastic Security prebuilt rules **Threat Intel IP Address Indicator Match**, **Threat Intel URL Indicator Match** and **Threat Intel Hash Indicator Match**. For domains, create your own indicator match rule that compares a field such as `destination.domain` or `dns.question.name` with `threat.indicator.url.domain`. ThreatMon sends no registry indicators, so the Windows Registry rule does not apply.
- Enrich alerts with ThreatMon context in the **Threat Intelligence** tab of the alert details.
- Review the indicators in the **[Logs ThreatMon Threat Feed] Indicators Overview** dashboard.

## What do I need to use this integration?

- A ThreatMon subscription with the IOC feed.
- The **IOC/Feed API Key**. You find it in the ThreatMon dashboard under **Settings > Integrations > Settings**. It is a separate key from the External API Key. If you renew the key in ThreatMon, update it in this integration too.
- Outbound HTTPS access from the Elastic Agent to `ioc.threatmonit.io` on port 443. The IOC host does not use IP allowlisting.

## How do I deploy this integration?

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/docs/reference/fleet/install-elastic-agents). You can install only one Elastic Agent per host.

### Onboard and configure

1. In Kibana, go to **Management > Integrations**.
2. Search for **ThreatMon Threat Feed** and select it.
3. Select **Add ThreatMon Threat Feed**.
4. Paste the **IOC/Feed API Key**.
5. Keep the default collections, interval (5 minutes) and initial interval (24 hours), or adjust them.
6. Save the integration.

### Validation

1. In Kibana, go to **Analytics > Dashboards** and open **[Logs ThreatMon Threat Feed] Indicators Overview**. The first indicators appear within a few minutes.
2. In **Discover**, search the `logs-ti_threatmon_latest.indicator` index. It fills a few minutes after the source data stream, when the transform has run.
3. In Elastic Security, go to **Rules > Detection rules (SIEM)**, enable the **Threat Intel ... Indicator Match** rules, and add `logs-ti_threatmon_latest.indicator` to their indicator index patterns if it is not covered by `logs-ti_*`.
4. If the dashboard stays empty, look at its last section, **Collection errors**: it lists the requests to ThreatMon that failed and why.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `error.message` says the IOC/Feed API Key was rejected (HTTP 401 or 403) | The key is wrong, was renewed, or is the External API Key. Copy the IOC/Feed API Key again from **Settings > Integrations > Settings**. |
| `unknown collection ID` (HTTP 404) | A collection ID in **Collections** is wrong. Restore the default list. |
| The latest index is empty, but the data stream has documents | The transform runs every 30 seconds with a 2 minute delay. Check it in **Stack Management > Transforms** (`logs-ti_threatmon.latest_ioc-*`). |
| Fewer indicators than expected after the first run | The first run reads only the **Initial Interval** (24 hours by default). Increase it before the first run; each collection holds more than a year of history, so a long initial interval reads a large volume. |
| An indicator disappeared from the latest index | It expired (`threatmon.indicator.expiration_date`) or ThreatMon marked it inactive. |

For help with ThreatMon, contact [support@threatmonit.io](mailto:support@threatmonit.io).

## Data retention

The `indicator` data stream keeps raw indicator documents for a short time, because the `latest_ioc` transform keeps the current version of every active indicator in `logs-ti_threatmon_latest.indicator`:

- **Stateful deployments** use the ILM policy `logs-ti_threatmon.indicator-default_policy`: rollover every day, deletion 5 days after rollover.
- **Serverless** uses the data stream lifecycle with a 5 day data retention.

To keep the raw documents longer, change the ILM policy (or the data stream lifecycle) in Kibana. Package upgrades can reinstall the default policy.

## Performance and scaling

- With the default settings the integration reads seven collections every 5 minutes, one request per collection when nothing changed.
- Pages hold up to 500 indicators. **Maximum Pages Per Interval** (1000 by default) caps the requests in one interval; the rest is read in the next interval.
- The latest index holds one document per active indicator.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### indicator

The `indicator` data stream collects STIX 2.1 indicators from the ThreatMon TAXII 2.1 server.

#### Example

An example event for `indicator` looks as following:

```json
{
    "@timestamp": "2026-11-28T07:41:00.000Z",
    "agent": {
        "ephemeral_id": "95270cda-af45-4447-aad4-c562d7e9aad6",
        "id": "ea44ece7-bd13-49f1-a666-1b8819db700b",
        "name": "elastic-agent-68706",
        "type": "filebeat",
        "version": "9.4.10"
    },
    "data_stream": {
        "dataset": "ti_threatmon.indicator",
        "namespace": "71899",
        "type": "logs"
    },
    "ecs": {
        "version": "9.3.0"
    },
    "elastic_agent": {
        "id": "ea44ece7-bd13-49f1-a666-1b8819db700b",
        "snapshot": false,
        "version": "9.4.10"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "threat"
        ],
        "dataset": "ti_threatmon.indicator",
        "id": "indicator--11111111-1111-5111-8111-000000000006",
        "ingested": "2026-11-28T21:37:16Z",
        "kind": "enrichment",
        "module": "ti_threatmon",
        "original": "{\"confidence\":80,\"created\":\"2026-11-28T07:40:00.000Z\",\"id\":\"indicator--11111111-1111-5111-8111-000000000006\",\"indicator_types\":[\"malicious-activity\"],\"labels\":[\"Malware\"],\"modified\":\"2026-11-28T07:40:00.000Z\",\"name\":\"203.0.113.250\",\"object_marking_refs\":[\"marking-definition--f88d31f6-486f-44da-b317-01333bde0b82\"],\"pattern\":\"[ipv4-addr:value = '203.0.113.250']\",\"pattern_type\":\"stix\",\"pattern_version\":\"2.1\",\"spec_version\":\"2.1\",\"type\":\"indicator\",\"valid_from\":\"2026-11-28T07:40:00Z\",\"x_threatmon_categories\":[\"Botnet/Malware\"],\"x_threatmon_confidence_level\":\"strong\",\"x_threatmon_geo_location\":\"US\",\"x_threatmon_last_seen\":\"2026-11-28T07:41:00+00:00\",\"x_threatmon_score\":30,\"x_threatmon_severity\":\"low\",\"x_threatmon_source\":[\"ThreatFox\"],\"x_threatmon_status\":\"inactive\"}",
        "risk_score": 30,
        "severity": 21,
        "type": [
            "indicator"
        ]
    },
    "input": {
        "type": "cel"
    },
    "labels": {
        "is_ioc_transform_source": "true"
    },
    "related": {
        "ip": [
            "203.0.113.250"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "ti_threatmon-indicator",
        "Malware"
    ],
    "threat": {
        "feed": {
            "dashboard_id": "ti_threatmon-0b6c1f30-cc4f-11f0-9f5e-3d1b2c7a9e01",
            "description": "ThreatMon threat intelligence indicators, read from the ThreatMon TAXII 2.1 server.",
            "name": "ThreatMon",
            "reference": "https://threatmon.io/"
        },
        "indicator": {
            "confidence": "High",
            "first_seen": "2026-11-28T07:40:00.000Z",
            "geo": {
                "country_iso_code": "US"
            },
            "ip": "203.0.113.250",
            "last_seen": "2026-11-28T07:41:00.000Z",
            "marking": {
                "tlp": "AMBER",
                "tlp_version": "1.0"
            },
            "modified_at": "2026-11-28T07:40:00.000Z",
            "name": "203.0.113.250",
            "provider": "ThreatFox",
            "type": "ipv4-addr"
        }
    },
    "threatmon": {
        "indicator": {
            "categories": "Botnet/Malware",
            "collection": {
                "id": "bbbbbbbb-0000-4000-8000-000000000002"
            },
            "confidence": 80,
            "confidence_level": "strong",
            "expiration_date": "2026-11-28T21:37:16.505Z",
            "id": "indicator--11111111-1111-5111-8111-000000000006",
            "indicator_types": "malicious-activity",
            "labels": "Malware",
            "object_marking_refs": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
            "pattern": "[ipv4-addr:value = '203.0.113.250']",
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "severity": "low",
            "spec_version": "2.1",
            "status": "inactive",
            "valid_from": "2026-11-28T07:40:00.000Z",
            "value": "203.0.113.250"
        }
    }
}
```

#### Exported fields

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of Filebeat input. | keyword |
| labels.is_ioc_transform_source | Indicates whether an IOC is in the raw source data stream, or the in latest destination index. | constant_keyword |
| threat.indicator.type | Type of indicator as represented by Cyber Observable in STIX 2.0. | keyword |
| threatmon.indicator.categories | The ThreatMon categories of the indicator, for example `Botnet/Malware`. | keyword |
| threatmon.indicator.collection.id | The TAXII collection the indicator was read from. | keyword |
| threatmon.indicator.collection.name | The title of that TAXII collection. | keyword |
| threatmon.indicator.confidence | The STIX confidence, 0 to 100. | long |
| threatmon.indicator.confidence_level | The ThreatMon confidence level, validated, strong or weak. | keyword |
| threatmon.indicator.expiration_date | When the indicator expires in Elastic: now for inactive indicators, otherwise `valid_until`, otherwise the last seen time plus the configured IOC expiration duration. Expired indicators are removed from the latest index. | date |
| threatmon.indicator.id | The STIX ID of the indicator. It is stable for an indicator value. | keyword |
| threatmon.indicator.indicator_types | The STIX indicator types, for example `malicious-activity`. | keyword |
| threatmon.indicator.labels | ThreatMon labels, such as the malware family. | keyword |
| threatmon.indicator.object_marking_refs | The STIX marking definitions of the indicator (TLP). | keyword |
| threatmon.indicator.pattern | The STIX pattern. | keyword |
| threatmon.indicator.pattern_type | The pattern language, `stix`. | keyword |
| threatmon.indicator.pattern_version | The version of the pattern language. | keyword |
| threatmon.indicator.port | The port of an IP:port indicator. | long |
| threatmon.indicator.resolved_ips | The IP addresses a domain resolved to. | ip |
| threatmon.indicator.severity | The ThreatMon severity, low, medium, high or critical. | keyword |
| threatmon.indicator.spec_version | The STIX specification version. | keyword |
| threatmon.indicator.status | The ThreatMon status of the indicator, active or inactive. | keyword |
| threatmon.indicator.valid_from | When the indicator becomes valid. | date |
| threatmon.indicator.valid_until | When the indicator stops being valid, if ThreatMon sets it. | date |
| threatmon.indicator.value | The value taken from the STIX pattern, after reclassification. | keyword |
| threatmon.indicator.value_type | The STIX object type when it has no ECS indicator type, for example `cryptocurrency-wallet` for wallet addresses that ThreatMon sends as domain names. | keyword |


### Inputs used

These inputs can be used with this integration:
<details>
<summary>cel</summary>

## Setup

For more details about the CEL input settings, check the [Filebeat documentation](https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-input-cel.html).

Before configuring the CEL input, make sure you have:
- Network connectivity to the target API endpoint
- Valid authentication credentials (API keys, tokens, or certificates as required)
- Appropriate permissions to read from the target data source

### Collecting logs from CEL

To configure the CEL input, you must specify the `request.url` value pointing to the API endpoint. The interval parameter controls how frequently requests are made and is the primary way to balance data freshness with API rate limits and costs. Authentication is often configured through the `request.headers` section using the appropriate method for the service.

NOTE: To access the API service, make sure you have the necessary API credentials and that the Filebeat instance can reach the endpoint URL. Some services may require IP whitelisting or VPN access.

To collect logs via API endpoint, configure the following parameters:

- API Endpoint URL
- API credentials (tokens, keys, or username/password)
- Request interval (how often to fetch data)
</details>


### API usage

This integration uses the ThreatMon TAXII 2.1 API:

- `GET /taxii/collections/{id}/objects/` with `added_after`, `limit` and `next`.
