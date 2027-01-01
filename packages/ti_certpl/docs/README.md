# CERT Polska Warning List Integration

The CERT Polska Warning List integration ingests the [Warning List](https://cert.pl/en/warning-list/) (Lista Ostrzeżeń) published by CERT Polska at `hole.cert.pl` into Elasticsearch. The Warning List holds domains that CERT Polska found phishing for personal data or credentials, or otherwise defrauding internet users in Poland. It is maintained 24 hours a day and is used by Polish telecommunication operators, DNS providers and organizations to block these domains. Indicators ingested with this integration can be explored in [**Intelligence** → **Indicators**](https://www.elastic.co/guide/en/security/current/indicators-of-compromise.html) in Kibana and matched against your own events with indicator match rules.

This integration is not affiliated with, or endorsed by, NASK-PIB or CERT Polska.

## Overview

### Compatibility

This integration reads version 2 of the Warning List interface at `https://hole.cert.pl/domains/v2/`, described in the [Warning List API specification](https://hole.cert.pl/schema/certpl_lista_ostrzezen_api_v2.pdf).

### How it works

CERT Polska publishes every change to the list in a yearly actions log, `actions_<year>.log`. Each line records one action: a domain being blocked (added to the list) or unblocked (removed from it), with the identifier of the list entry and the time of the action. CERT Polska only appends actions to the log, so Elastic Agent reads it with the CEL input and HTTP range requests: on each poll it downloads only the actions added since the previous poll. On the first run it reads the actions of the last `initial_interval` (184 days by default), which covers every entry that can still be on the list. When a year ends, the agent finishes the file of that year and continues with the next one.

An ingest pipeline maps each action to the ECS `threat.indicator.*` fields. A [transform](https://www.elastic.co/guide/en/elasticsearch/reference/current/transforms.html) keeps the current state of each list entry in a destination index:

- a blocked domain stays in the destination index for as long as CERT Polska keeps it on the list: 6 calendar months after it was added. A domain that is still dangerous after that is listed again as a new entry.
- an unblocked domain is removed from the destination index as soon as the unblock is collected, as the specification requires.

## What data does this integration collect?

The integration collects one data stream:

- `warning_list`: block and unblock actions of the Warning List. Each document holds the domain (`threat.indicator.url.domain`), its registered domain, top-level domain and subdomain, the identifier of the list entry (`certpl.warning_list.register_position_id`), the action (`event.action`, `block` or `unblock`) and its time (`@timestamp`). For blocks, `threat.indicator.first_seen` is the time the domain was added to the list.

The list is public and can be used for any purpose, so indicators are marked `TLP:CLEAR`.

### Supported use cases

- Match DNS queries, proxy and web traffic, and email links against domains used in phishing and fraud campaigns that target users in Poland.
- Investigate whether a domain is, or was, on the Warning List, and when it was added or removed.
- Follow the volume of newly listed domains and the top-level domains they use.

## What do I need to use this integration?

- Elastic Stack: Elasticsearch for storing data and Kibana for viewing it. You can use Elastic Cloud or self-manage the Elastic Stack.
- Elastic Agent with outbound HTTPS access to `hole.cert.pl`, or an Elastic Managed deployment. The list is public, so no account or API key is needed.
- A proxy, if one is used, must pass the HTTP `Range` request header through.

## How do I deploy this integration?

This integration supports both Elastic Managed and Agent-based installations.

### Elastic Managed installation

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it. This functionality is in beta and is subject to change. Beta features are not subject to the support SLA of official GA features.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md).

### Onboard and configure

1. In Kibana, go to **Management** → **Integrations** and search for **CERT Polska Warning List**.
2. Click **Add CERT Polska Warning List**.
3. Adjust the settings if needed. The defaults follow the recommendations of CERT Polska.
4. Save the integration and add it to an agent policy, or choose Elastic Managed deployment.

The settings are:

- **Interval**: time between polls, `5m` by default. CERT Polska asks for the list to be refreshed every 5 minutes. Each poll downloads only the new actions, typically a few kilobytes.
- **Initial Interval**: how far back to collect actions on the first run, `184d` by default. The first run reads the actions log of the current year, and of the previous year when the interval reaches into it, about 35 MB per year, in requests of **Batch Size** bytes.
- **IOC Expiration Duration**: how long after it was added a blocked domain stays in the latest index. A domain never stays longer than it is on the list, 6 calendar months, so the default of `184d` follows the list exactly. Set a shorter duration to expire domains earlier.

Advanced settings hold the Warning List URL, the batch size, proxy and SSL options, and the request tracer.

### Validation

1. Check that the Elastic Agent reports a healthy status in Fleet.
2. Within a few minutes, documents appear in `logs-ti_certpl.warning_list-*` in Discover. The first run collects the actions of the last 184 days, more than 100,000 of them.
3. Within a few minutes after that, the transform fills `logs-ti_certpl_latest.warning_list`. Its document count is close to the number of domains in [domains.txt](https://hole.cert.pl/domains/v2/domains.txt).
4. Open the **[Logs CERT Polska Warning List] Overview** dashboard.

## Troubleshooting

- Documents with `error.id: range_not_supported` mean that a proxy between the agent and `hole.cert.pl` removed the `Range` header. Allow the header, or connect directly.
- Documents with `error.id: cursor_reset` mean that the actions log of the year was rewritten, so the agent read it again from the start. CERT Polska appends to the log, but can generate it again from scratch. The latest index is not affected, because it has one document per list entry. Actions that were already collected can appear again in the source data stream when they were stored in an earlier backing index, so count unblocks by `certpl.warning_list.register_position_id`. No action is needed.
- Documents with `event.kind: pipeline_error` carry the cause in `error.message`, and keep the raw action in `event.original`.

## Reference

### Matching events against the Warning List

CERT Polska asks for a listed domain and all its subdomains to be blocked, but not its parent domains: when `a.example.com` is listed, `a.example.com` and `b.a.example.com` are blocked, but `example.com` is not. Indicator match rules compare values exactly, so use two mappings to cover this:

- the domain of the event, such as `dns.question.name`, `url.domain` or `destination.domain`, against `threat.indicator.url.domain`. This matches the listed domains themselves.
- the registered domain of the event, such as `dns.question.registered_domain` or `url.registered_domain`, against `threat.indicator.url.domain`. This matches every subdomain of a listed domain that is itself a registered domain, which is the case for about 70% of the list.

Subdomains of a listed domain that is not a registered domain, such as `x.a.example.com` for `a.example.com`, are not matched by either mapping.

Point the rules at the `logs-ti_certpl_latest.warning_list` alias, and do not limit the indicator query by time. A domain stays on the list for 6 months, so a filter such as `@timestamp >= "now-30d/d"`, which the prebuilt indicator match rules use, only matches domains added in the last 30 days. Its documents carry `labels.is_ioc_transform_source: false`, and the documents in the source data stream carry `true`.

### IOC expiration

The pipeline writes the time at which an indicator leaves the latest index to `certpl.warning_list.deleted_at`. For a block it is the time CERT Polska removes the entry from the list, 6 calendar months after it was added, or the time it was added plus `ioc_expiration_duration` if that is earlier. For an unblock it is the time of the unblock. The transform removes an entry once that time has passed, at its next checkpoint. Checkpoints run when new actions are collected, so when CERT Polska adds no domains for a while, an expired entry can stay in the destination index until the next domain is listed, usually within minutes. The key of the transform is the list entry, `certpl.warning_list.register_position_id`, so an unblock removes exactly the entry it names, and a domain listed again gets an entry of its own.

- The source data stream (`logs-ti_certpl.warning_list-*`) holds every collected action. See [Data retention](#data-retention) for how long.
- The destination index (`logs-ti_certpl_latest.dest_warning_list-*`) holds one document per entry that is currently on the list. It is aliased as `logs-ti_certpl_latest.warning_list`.

### Data retention

Every action is collected once, and the latest transform keeps the current state of each entry in its destination index, so the source data stream does not need to keep data for long. The package bounds its growth with a retention that depends on the deployment type:

| Data stream | Self-managed and Elastic Cloud Hosted (ILM policy) | Serverless (data stream lifecycle) |
|---|---|---|
| `logs-ti_certpl.warning_list-*` | `logs-ti_certpl.warning_list-default_policy`: roll over after 1d, delete 7d after rollover | delete after 7d |

The transform destination index is not affected by either. The agent does not collect an action again, so if the transform is stopped for longer than the retention, the actions that were deleted before it processed them are lost. Restart the transform within the retention, or extend the retention first. To keep the history of actions for longer:

- Self-managed and Elastic Cloud Hosted: edit the ILM policy in Kibana under **Stack Management** → **Index Lifecycle Policies**, or with `PUT _ilm/policy/<policy name>`. A package upgrade reinstalls the package's ILM policies, so check your change after upgrading.
- Serverless: set the retention on the data stream, for example `PUT _data_stream/logs-ti_certpl.warning_list-default/_lifecycle` with the body `{"data_retention": "365d"}`. Replace `default` with your namespace.

To view only Warning List indicators in the Intelligence page, filter with:

```
threat.feed.name: "CERT Polska Warning List"
```

### Terms of use

According to CERT Polska, the Warning List can be used by anyone for any purpose, including commercial purposes, without any representation or warranty as to its completeness, accuracy or the malicious nature of the domains on it. Users decide whether to block a domain at their own risk. The owner of a listed domain can object to the listing with the President of the Office of Electronic Communications (UKE). See the [Warning List page](https://cert.pl/en/warning-list/) for the full data usage policy.

### Warning List

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| certpl.warning_list.deleted_at | Time at which the indicator is removed from the latest index. For a block it is the time CERT Polska removes the entry from the list, 6 calendar months after it was added, or the time it was added plus the IOC expiration duration when that is earlier. For an unblock it is the time of the unblock. | date |
| certpl.warning_list.ioc_expiration_duration | The configured IOC expiration duration. | keyword |
| certpl.warning_list.register_position_id | Identifier of the Warning List entry (`RegisterPositionId`). A block and the unblock that later removes it share the same identifier. | keyword |
| certpl.warning_list.sort_time | Ordering time of the action used by the latest transform. It is the action time, plus one millisecond for unblocks, so that an unblock recorded in the same second as its block replaces it. | date |
| data_stream.dataset | Data stream dataset name. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of Filebeat input. | keyword |
| labels.is_ioc_transform_source | Indicates whether an IOC is in the raw source data stream, or the in latest destination index. | constant_keyword |
| threat.feed.dashboard_id | Dashboard ID used for Kibana CTI UI. | constant_keyword |
| threat.feed.name | Display friendly feed name. | constant_keyword |


An example event for `warning_list` looks as following:

```json
{
    "@timestamp": "2026-12-18T07:31:14.000Z",
    "agent": {
        "ephemeral_id": "d89f1e48-e5d9-4e92-8bf0-e0bc6b61d1ca",
        "id": "7f8f5b8c-47b4-4b4e-b18d-11544e374ad3",
        "name": "elastic-agent-64819",
        "type": "filebeat",
        "version": "9.6.0"
    },
    "certpl": {
        "warning_list": {
            "deleted_at": "2027-06-18T07:31:14.000Z",
            "ioc_expiration_duration": "36500d",
            "register_position_id": "753899",
            "sort_time": "2026-12-18T07:31:14.000Z"
        }
    },
    "data_stream": {
        "dataset": "ti_certpl.warning_list",
        "namespace": "24885",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "7f8f5b8c-47b4-4b4e-b18d-11544e374ad3",
        "snapshot": false,
        "version": "9.6.0"
    },
    "event": {
        "action": "block",
        "agent_id_status": "verified",
        "category": [
            "threat"
        ],
        "dataset": "ti_certpl.warning_list",
        "ingested": "2026-12-30T07:03:41Z",
        "kind": "enrichment",
        "module": "ti_certpl",
        "original": "{\"RegisterPositionId\": 753899, \"DomainAddress\": \"host-1.example.com\", \"ActionTime\": \"2026-12-18T07:31:14+00:00\", \"ActionType\": \"block\"}",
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
    "tags": [
        "preserve_original_event",
        "forwarded",
        "certpl-warning_list"
    ],
    "threat": {
        "feed": {
            "dashboard_id": "ti_certpl-5b1e7f3c-6a1d-4c8e-9a51-2d3f0c7e9b10",
            "description": "Domains that CERT Polska found phishing for personal data or credentials, or otherwise defrauding internet users in Poland. Domains and their subdomains should be blocked.",
            "name": "CERT Polska Warning List",
            "reference": "https://cert.pl/en/warning-list/"
        },
        "indicator": {
            "first_seen": "2026-12-18T07:31:14.000Z",
            "marking": {
                "tlp": "CLEAR",
                "tlp_version": "2.0"
            },
            "name": "host-1.example.com",
            "provider": "CERT Polska",
            "type": "domain-name",
            "url": {
                "domain": "host-1.example.com",
                "registered_domain": "example.com",
                "subdomain": "host-1",
                "top_level_domain": "com"
            }
        }
    }
}
```
