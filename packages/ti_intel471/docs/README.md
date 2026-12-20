# Intel 471 Integration

The Intel 471 integration collects threat indicators from
[Intel 471](https://intel471.com/)'s Indicators API, indexed as ECS
`threat.indicator` documents, ready for Elastic Security indicator match rules
and the Intelligence page.

Indicators come in two threat types:

- **Malware**: domains, email addresses, file hashes (MD5, SHA-1, SHA-256,
  SSDeep), IPv4 addresses, URLs and YARA rules, each linked to a malware family.
- **Bulletproof hosting**: domains and IPv4 addresses belonging to bulletproof
  hosting services, each linked to the hosting provider (no malware family).

Every indicator has a confidence score, first/last seen times and Intel 471
General Intelligence Requirements (GIRs). Most also have a description, an
expiry time and MITRE ATT&CK tactics; YARA rules have none of these three. IPv4
indicators usually include geolocation and autonomous system (ASN) details.

## Data streams

- **indicator**: follows the Indicators API stream (`/integrations/indicators/v1/indicators/stream`).

## Requirements

- Kibana 9.4 or later, and an Elastic Agent unless you use Elastic Managed
  deployment (see below).
- An Intel 471 **Client ID** and **Client Secret** with access to the Indicators
  API, issued by the
  [Intel 471 Developer Portal](https://developer.intel471.com/).

This integration supports both Elastic Managed and Agent-based installations.

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

## Setup

1. In Kibana, go to **Management > Integrations**, search for **Intel 471** and
   click **Add Intel 471**.
2. Enter the **Client ID** and **Client Secret**.
3. Optionally set the **Initial Interval** (how far back the first run starts,
   `24h` by default) and the **Threat Type** filter; **Indicator Type** and
   **Confidence** are under the advanced options.
4. Under **Where to add this integration?**, choose **Elastic Managed** to let
   Elastic run the collector, or an agent policy of your own; then save.

## How collection works

The data stream follows the API stream with an opaque cursor:

- On the first run it starts at *now − Initial Interval*. That start point and the
  filters are stored with the cursor and sent unchanged on every request; only the
  cursor (`cursor_next`) advances.
- Each interval it pages until a page comes back with fewer indicators than the
  page size, then stores the last cursor and waits for the next interval.
- The cursor is saved only after the page's events are published, so a failure
  re-fetches the page (at-least-once delivery). The document ID is a hash of the
  item exactly as received, so a copy re-fetched before the data stream rolls
  over (daily) is rejected as a duplicate, while any change (a revocation, new
  expiry or new sighting) is indexed as a new document. A copy re-fetched after
  a rollover is stored again in the raw data stream; the latest IOC index still
  keeps one copy of each indicator.
- Changing a filter discards the cursor and starts the stream again from
  *now − Initial Interval*. Changing only the Initial Interval has no effect once
  the first run has happened.
- The cursor is kept on the agent (in its Filebeat registry), not in
  Elasticsearch. It survives agent restarts, but **disabling the integration's
  input in Fleet discards it**, as do changing the API URL and removing and
  re-adding the integration. Collection then starts again from
  *now − Initial Interval*, and indicators that changed in between are missed
  (see Troubleshooting).
- Requests are retried with backoff on HTTP 429 and 5xx. Other errors, or retries
  running out, are reported as `error.message` documents and the cursor is left
  unchanged, so the next interval tries the same request again. If the very
  first request fails (for example with wrong credentials), no start point is
  stored yet: each later attempt starts again from *now − Initial Interval*.
  Indicators that changed only between the first attempt's start point and the
  one that finally succeeds aren't collected; if that matters, raise the
  Initial Interval to cover the delay before fixing the error.

Requests identify themselves with the `User-Agent` `Intel471-Elastic/<version>`.

## Expiration of indicators of compromise (IOCs)

A transform (`logs-ti_intel471_latest.indicator`) keeps the latest copy of each
indicator, which is what detection rules should query. An indicator is removed
from it when `intel471.indicator.ioc_expired_at` passes:

- revoked indicators (`revocation.revoked: true`) expire at ingest, even if
  nothing else about the indicator changed;
- otherwise the API's `expiration_ts` is used;
- indicators without `expiration_ts` (for example YARA rules) expire **IOC
  Expiration Duration** (default `90d`) after they were last seen.

`intel471.indicator.ioc_expiration_reason` records which rule applied. The
transform runs every 30 seconds and waits 2 minutes for late-arriving data, so
an expired or revoked indicator leaves the latest index within about 3 minutes.
When an indicator is received again, its most recently received version wins,
even within the same page: a revocation always replaces the live copy it follows.

### Data retention

The source data stream (`logs-ti_intel471.indicator-*`) keeps raw documents for about 5 days: the
package's ILM policy rolls them over daily and deletes them 4 days later, or
the data stream lifecycle keeps them 5 days where ILM isn't used (Serverless).
The latest index holds the current state.

## Dashboards

The package has two dashboards, linked to each other:

- **[Logs Intel 471] Overview**: the health of the integration, as of now: when
  data last arrived, how much arrived in the last hour, 24 hours and 5 days, and
  errors in the last 24 hours; below, the collection errors of the last 5 days.
  Whether the stream is running is shown by the agent's status in Fleet.
- **[Logs Intel 471] Indicators**: active indicators over time and the list of
  them, filtered by type, malware family, confidence or the indicator value.
  Expand a row to see the whole indicator.
The Indicators dashboard reads the latest index, so each indicator is counted
once, in its current version. It opens on the last 30 days; the time picker
filters on `@timestamp` (last seen, not ingestion time). The Overview always shows the current state and ignores the
time picker.

## Troubleshooting

- `401`/`403` in `error.message`: check the Client ID/Secret and that your
  account has access to the Indicators API.
- Less history than expected: the first run only fetches indicators from the
  last **Initial Interval**, and that start point is fixed once collection has
  begun. To backfill further, remove the integration and add it again with a
  larger Initial Interval; the new integration starts with a fresh cursor.
- Indicators missing after the input was disabled and re-enabled: re-enabling
  starts from *now − Initial Interval*. Before re-enabling, raise the Initial
  Interval to cover the pause. Indicators fetched again are stored once more in
  the raw data stream (duplicates are only rejected within the current daily
  index), but the latest IOC index keeps one copy of each, so only the missed
  indicators change what the dashboards show. To pause collection without
  losing the cursor, stop the agent instead of disabling the input.
- Nothing in Discover for recent runs: `@timestamp` is the indicator's last seen
  time, not when it was ingested, so a short time range can be empty. Filter on `event.ingested` instead.
- Enable **request tracing** temporarily to log requests and responses on the agent.

## Logs reference

### indicator

An example event for `indicator` looks as following:

```json
{
    "@timestamp": "2026-11-08T17:21:25.000Z",
    "agent": {
        "ephemeral_id": "2e159d75-35d7-4bba-9414-24c529cb3411",
        "id": "adf1fd2a-bf5f-4cda-855e-41b0856b7613",
        "name": "elastic-agent-37624",
        "type": "filebeat",
        "version": "9.5.7"
    },
    "data_stream": {
        "dataset": "ti_intel471.indicator",
        "namespace": "17670",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "adf1fd2a-bf5f-4cda-855e-41b0856b7613",
        "snapshot": false,
        "version": "9.5.7"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "threat"
        ],
        "dataset": "ti_intel471.indicator",
        "id": "malware-indicator--00000000-0000-5000-8000-000000000003",
        "ingested": "2026-12-18T11:33:50Z",
        "kind": "enrichment",
        "module": "ti_intel471",
        "original": "{\"activity\":{\"first_seen_ts\":\"2026-11-03T02:36:12Z\",\"last_seen_ts\":\"2026-11-08T17:21:25Z\"},\"classification\":{\"girs\":[{\"name\":\"Information-stealer malware\",\"path\":\"1.1.5\"},{\"name\":\"Windows\",\"path\":\"1.4.1\"}]},\"confidence\":85,\"data\":{\"email\":\"user-1@domain-3.example\"},\"description\":\"agent_tesla exfiltration email receiver\",\"expiration_ts\":\"2027-02-06T17:21:25Z\",\"id\":\"malware-indicator--00000000-0000-5000-8000-000000000003\",\"kill_chain_phases\":[{\"kill_chain_name\":\"mitre-attack\",\"phase_name\":\"exfiltration\"}],\"pattern\":\"[email-addr:value = 'user-1@domain-3.example']\",\"pattern_type\":\"stix\",\"pattern_version\":\"2.1\",\"threat\":{\"data\":{\"malware\":{\"family\":\"agent_tesla\",\"id\":\"malware--00000000-0000-5000-8000-000000000002\",\"variant\":\"v3_variant_h\"},\"malware_family\":{\"id\":\"malware-family--00000000-0000-5000-8000-000000000002\",\"name\":\"agent_tesla\"}},\"type\":\"malware\"},\"type\":\"email\"}",
        "type": [
            "indicator"
        ]
    },
    "input": {
        "type": "cel"
    },
    "intel471": {
        "indicator": {
            "classification": {
                "girs": {
                    "name": [
                        "Information-stealer malware",
                        "Windows"
                    ],
                    "path": [
                        "1.1.5",
                        "1.4.1"
                    ]
                }
            },
            "confidence": 85,
            "expiration_ts": "2027-02-06T17:21:25.000Z",
            "ioc_expiration_reason": "expiration_ts",
            "ioc_expired_at": "2027-02-06T17:21:25.000Z",
            "kill_chain_phases": {
                "kill_chain_name": "mitre-attack",
                "phase_name": "exfiltration"
            },
            "pattern": "[email-addr:value = 'user-1@domain-3.example']",
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "received_at": "2026-12-18T11:33:50.125152Z",
            "threat": {
                "data": {
                    "malware": {
                        "family": "agent_tesla",
                        "id": "malware--00000000-0000-5000-8000-000000000002",
                        "variant": "v3_variant_h"
                    },
                    "malware_family": {
                        "id": "malware-family--00000000-0000-5000-8000-000000000002",
                        "name": "agent_tesla"
                    }
                },
                "type": "malware"
            },
            "type": "email"
        }
    },
    "labels": {
        "is_ioc_transform_source": "true"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "intel471-indicator"
    ],
    "threat": {
        "feed": {
            "description": "Threat indicators from the Intel 471 Indicators API.",
            "name": "Intel 471",
            "reference": "https://intel471.com/"
        },
        "framework": "MITRE ATT&CK",
        "indicator": {
            "confidence": "High",
            "description": "agent_tesla exfiltration email receiver",
            "email": {
                "address": "user-1@domain-3.example"
            },
            "first_seen": "2026-11-03T02:36:12.000Z",
            "last_seen": "2026-11-08T17:21:25.000Z",
            "name": "user-1@domain-3.example",
            "provider": "Intel 471",
            "type": "email-addr"
        },
        "software": {
            "name": "agent_tesla",
            "type": "Malware"
        },
        "tactic": {
            "id": [
                "TA0010"
            ],
            "name": [
                "Exfiltration"
            ]
        }
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of Filebeat input. | keyword |
| intel471.indicator.classification.girs.name | GIR name. | keyword |
| intel471.indicator.classification.girs.path | GIR path, for example 1.1.13. | keyword |
| intel471.indicator.confidence | Confidence score for the indicator, 0-100. | long |
| intel471.indicator.data.file.type | File type, for example MSI or PEEXE_x86. | keyword |
| intel471.indicator.data.ipv4.geo_ip.isp.autonomous_system | Autonomous system, for example "AS64496 Example Networks". | keyword |
| intel471.indicator.data.ipv4.geo_ip.isp.isp | Internet service provider. | keyword |
| intel471.indicator.data.ipv4.geo_ip.isp.network | Network range (CIDR) containing the address. | keyword |
| intel471.indicator.data.ipv4.geo_ip.isp.organization | Organization the address is registered to. | keyword |
| intel471.indicator.data.ipv4.geo_ip.subdivision | Administrative subdivisions (states, provinces, ...). | keyword |
| intel471.indicator.data.yara.signature | YARA rule source. | match_only_text |
| intel471.indicator.data.yara.title | YARA rule name. | keyword |
| intel471.indicator.expiration_ts | When the indicator expires, as reported by the API. | date |
| intel471.indicator.ioc_expiration_reason | Why `ioc_expired_at` has its value (revoked, expiration_ts, or the configured fallback). | keyword |
| intel471.indicator.ioc_expired_at | When the indicator is removed from the latest IOC index. | date |
| intel471.indicator.kill_chain_phases.kill_chain_name | Kill chain framework. | keyword |
| intel471.indicator.kill_chain_phases.phase_name | Phase within the kill chain. | keyword |
| intel471.indicator.pattern | Detection pattern for the indicator (a STIX 2.1 pattern, or a YARA rule). | keyword |
| intel471.indicator.pattern_type | Pattern language, `stix` or `yara`. | keyword |
| intel471.indicator.pattern_version | Version of the pattern language. | keyword |
| intel471.indicator.received_at | When this version of the indicator was ingested, to the microsecond (plus one nanosecond for a revoked version). The latest IOC index keeps the version with the highest value. | date_nanos |
| intel471.indicator.revocation.revoked | Whether the indicator has been revoked. | boolean |
| intel471.indicator.threat.data.bulletproof_hosting.provider | Bulletproof hosting provider. | keyword |
| intel471.indicator.threat.data.malware.component | Malware component. | keyword |
| intel471.indicator.threat.data.malware.family | Malware family name. | keyword |
| intel471.indicator.threat.data.malware.id | Malware identifier. | keyword |
| intel471.indicator.threat.data.malware.variant | Malware variant. | keyword |
| intel471.indicator.threat.data.malware.version | Malware version. | keyword |
| intel471.indicator.threat.data.malware_family.id | Malware family identifier. | keyword |
| intel471.indicator.threat.data.malware_family.name | Malware family name. | keyword |
| intel471.indicator.threat.type | Threat type, `malware` or `bulletproof_hosting`. | keyword |
| intel471.indicator.type | Indicator type (domain, email, file, ipv4, url, yara). | keyword |
| labels.is_ioc_transform_source | Indicates whether an IOC is in the raw source data stream, or in the latest destination index. | constant_keyword |

