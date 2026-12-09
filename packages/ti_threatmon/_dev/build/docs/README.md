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

{{event "indicator"}}

#### Exported fields

{{fields "indicator"}}

### Inputs used

{{ inputDocs }}

### API usage

This integration uses the ThreatMon TAXII 2.1 API:

- `GET /taxii/collections/{id}/objects/` with `added_after`, `limit` and `next`.
