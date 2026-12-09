# ThreatMon Digital Risk Protection Integration for Elastic

## Overview

[ThreatMon](https://threatmonit.io/) is a threat intelligence, digital risk protection and external attack surface management platform. It monitors your brand, domains, executives and exposed assets on the surface, deep and dark web, and raises an alarm for each finding: phishing domains, fake social media accounts and mobile apps, leaked and stolen credentials, infostealer logs, compromised cards, dark web posts, vulnerabilities and misconfigurations of your assets, and more.

This integration brings the ThreatMon platform into Elasticsearch, in [Elastic Common Schema (ECS)](https://www.elastic.co/docs/reference/ecs) format:

- **Alarms**, and every later change of them (status, severity, findings). They appear as external alerts in Elastic Security.
- **Risk posture**: the company risk score and grade, the score of every ThreatMon module, and the alarm statistics, over time.
- **Vulnerability intelligence**: the CVEs of the products you subscribed to in ThreatMon (or all CVEs), with the ThreatMon scores (TMVS, the company risk BRVS, EPSS) and exploitation signals.
- **Digital Footprint**: your external attack surface inventory (IP addresses, domains, subdomains, websites, certificates, technologies, DNS records, cloud buckets) as entities.
- **Sandbox analyses**: the verdict, hashes, malware names and MITRE ATT&CK techniques of the files analyzed in the ThreatMon Sandbox.

For ThreatMon indicators of compromise (IP addresses, domains, URLs, file hashes), install the **ThreatMon Threat Feed** integration as well.

### Compatibility

- ThreatMon External API (`https://external.threatmonit.io/api/threatmon/external`).
- Elastic Stack 9.4 or later.

### How it works

Elastic Agent runs one [CEL input](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-cel) per data stream. Every data stream uses the same External API Key and can be turned off on its own.

**Alarms** (`alert`), every 5 minutes by default:

1. Asks the ThreatMon External API for the alarms changed since the last change it has seen, page by page, with a keyset cursor (`lastUpdateStartDate` and `afterAlarmCode`). The first run reads the alarms changed in the **Initial Interval** (the last year by default).
2. Re-reads a short **Lookback** window (30 minutes by default) before that point, because ThreatMon makes changes visible to this query a few minutes late. Alarms that an analyst approved later, which keep their older alarm code, are also caught this way.
3. Masks passwords, tokens, cookies, API keys, CVV codes and card numbers found in leak and stealer alarms, before the alarm leaves the agent.

An alarm read again in the lookback window gets the same document ID and is stored once; each change (for example Open to Resolved, or a new change date) is stored as a new document.

**Risk posture** (`risk`), every hour by default: reads the CISO dashboard and the alarm statistics, and stores one snapshot.

**Vulnerability intelligence** (`vulnerability`), every 6 hours by default: reads the CVEs updated since the last run (the first run reads the **Initial Interval**, 90 days by default). With the **subscribed** source it reads the CVEs of your subscribed products, by publication date over the **Update Window** (30 days by default), because ThreatMon filters them by publication date only. With the **all** source it reads every CVE that changed. A CVE that did not change is stored once a day at most; the latest index always holds its current version.

**Digital Footprint** (`asset`), every 24 hours by default: reads the full inventory of every asset type, page by page, and stores each asset as an entity (`event.kind: asset`).

**Sandbox analyses** (`sandbox`), every 15 minutes by default: reads the submissions that finished since the last run (the first run reads the **Initial Interval**, 30 days by default) and stores one document per analysis result (one per file of an archive). Large behavior data is trimmed to the verdict, file, indicators, MITRE ATT&CK techniques, network nodes and summaries.

The cursors are kept in the agent's registry, so a restart continues where it stopped.

[Transforms](https://www.elastic.co/docs/explore-analyze/transforms) keep the latest version of every alarm (`logs-threatmon_latest.alert`), CVE (`logs-threatmon_latest.vulnerability`) and asset (`logs-threatmon_latest.asset`). Use them for the current state. An asset that is not in the inventory for 3 days is removed from the latest index. The Digital Footprint data stream keeps 30 days of daily snapshots (one document per asset and day); the other data streams use the default retention of your cluster.

All connections are outbound HTTPS from the agent to `external.threatmonit.io` on port 443. The External API allows 10 requests per 10 seconds per key. The data streams share that budget, so together they never send more than one request per second: alarms 0.3, Digital Footprint 0.4, and risk, vulnerability intelligence and sandbox 0.1 requests per second each. Each data stream has an advanced **Request Rate** setting for these values. A rate limit (HTTP 429) is retried with backoff, and the next interval continues where the previous one stopped.

## What data does this integration collect?

### Alarms

The `alert` data stream collects ThreatMon alarms of all categories:

| ThreatMon category | Examples |
| --- | --- |
| Attack Surface Intelligence | New and expiring assets, SSL certificate expiry, open ports, vulnerabilities (CVEs) of your assets, misconfigurations, web application findings, reputation (blocklisted assets) |
| Brand Intelligence | Phishing and look-alike domains, fake social media accounts, suspicious mobile apps, code repository leaks, web mentions |
| Dark Web Intelligence | Breaches and combolists, infostealer (botnet) logs, black market access sales, compromised cards, underground posts and ransomware incidents |
| VIP Intelligence | Credentials and infected machines of executives |
| Strategic Intelligence | Attacks on your sector and region |

Each alarm is mapped to ECS:

- `event.kind: alert`, `event.id` (the ThreatMon alarm code), `event.severity` and `event.risk_score` (Critical 99, High 73, Medium 47, Low 21, Information 1), `@timestamp` (when ThreatMon raised the alarm), `event.url` (the alarm's page in the ThreatMon dashboard).
- `rule.name` and `message` (title), `rule.ruleset` (category), `rule.category` (subcategory), `rule.description`, `event.reason` (alarm type).
- `related.hosts`, `related.ip` and `related.user` from the findings, so you can pivot to your own logs; `vulnerability.id` for the CVEs of vulnerability alarms.
- `threatmon.alert.*`: status and severity as ThreatMon names them, findings (`threatmon.alert.findings`, one object per finding), finding IDs, screenshot names (`threatmon.alert.screenshots`), mitigation, source, last change date and, for MSSP accounts, the customer name.

### Risk posture

The `risk` data stream stores one snapshot per interval (`event.kind: metric`):

- `threatmon.risk.score` and `threatmon.risk.grade` (A to F), the confidence level, and the general assessment report.
- `threatmon.risk.modules.<module>.score`, `.grade` and `.enabled` for Attack Surface, Dark Web, Supply Chain, Brand, GRC, Threat Intelligence, Fraud and Surface Web. A module that is not in your subscription has `enabled: false` and score 0.
- `threatmon.risk.alarms.*`: the total, open and critical findings counts, and the counts by status, severity and category.
- The top alarms, assets, CVE alarms, targeted users and vulnerable technologies, the sector benchmark and the alarm heatmap, as flattened objects.

### Vulnerability intelligence

The `vulnerability` data stream stores one document per CVE version (`event.kind: enrichment`):

- `vulnerability.id`, `vulnerability.severity`, `vulnerability.score.base` and `.version` (the newest CVSS version: 4.0, 3.1, 3.0, then 2.0), `vulnerability.description`, `vulnerability.reference`.
- `event.risk_score`: the risk for your company (BRVS) when ThreatMon calculated it, else the ThreatMon Vulnerability Score (TMVS).
- `threatmon.vulnerability.*`: TMVS, BRVS, EPSS, exploit and proof of concept flags, known ransomware use, trend, every CVSS version, CWE, vendors, products, your subscribed products, and the number of your assets that are affected.

### Digital Footprint

The `asset` data stream stores one entity per asset (`event.kind: asset`, `entity.id`, `entity.name`, `entity.type`, `entity.sub_type`), with the type in `threatmon.asset.kind`:

| Asset type | ECS fields |
| --- | --- |
| `ip`, `cloud_ip` | `host.id`, `host.name`, `host.ip`; organization, country, ASN, reverse DNS, cloud provider |
| `domain`, `subdomain`, `cloud_subdomain`, `whois` | `related.hosts`, `related.ip`; domain type, registrant, expiry date |
| `website` | `url.*`; title, server header, status code, login page flag |
| `ssl` | `tls.server.x509.*`; grade, protocols, vulnerable flag |
| `technology` | product and version on the asset |
| `dns_record` | record type and value |
| `bucket`, `bucket_file` | bucket type, file name, URL and size |

### Sandbox analyses

The `sandbox` data stream stores one document per analysis result:

- `file.name`, `file.size`, `file.extension`, `file.hash.md5`, `.sha1`, `.sha256`, `related.hash`.
- `threatmon.sandbox.rating` (Malicious, Suspicious or Clean), `event.severity` (73, 47 or 1), the score, malware name, verdict source and the AI verdict.
- `threat.technique.*` and `threat.tactic.*` from the MITRE ATT&CK mapping of the analysis.
- `threatmon.sandbox.submission.*` (submission ID, file name, number of jobs, overall rating) and the trimmed behavior data.

### Supported use cases

- See ThreatMon alarms next to your other alerts in Elastic Security (as external alerts in **Explore**), and in the **[Logs ThreatMon] Alarms Overview** dashboard. With the detection rule of the ThreatMon workflows, open Critical and High alarms also become alerts in **Alerts**.
- List every alarm, CVE, asset, sandbox analysis and indicator in its dashboard, and expand a row to see the whole record. In the alarm tables, select a row to open the alarm in the ThreatMon dashboard, where you change its status.
- Correlate a phishing domain, a leaked username or an exposed IP address with your own logs through the `related.*` fields.
- Build detection rules on ThreatMon alarms, for example a rule that raises a case for every new Critical alarm of the Dark Web Intelligence category.
- Report the company risk score and the score of each ThreatMon module over time in the **[Logs ThreatMon] Risk Posture** dashboard.
- Prioritize patching with the **[Logs ThreatMon] Vulnerabilities** dashboard: the CVEs of your products with the highest company risk, an exploit or a proof of concept. Its time range (the last year by default) applies to the last update of each CVE.
- Keep an inventory of your external attack surface, and the certificates and domains that expire first, in the **[Logs ThreatMon] Digital Footprint** dashboard; match your exposed IP addresses and hosts with your own logs.
- Block or hunt the hashes of malicious sandbox files, and review their MITRE ATT&CK techniques, in the **[Logs ThreatMon] Sandbox Analyses** dashboard.

ThreatMon also provides Elastic Workflows and detection rules that open a case for each ThreatMon alarm with its screenshots, keep the alarm status and the case status in step in both directions, request takedowns and data removals, look up a CVE, and warn about certificates and domains that expire within 30 days. Ask [support@threatmonit.io](mailto:support@threatmonit.io) for them.

## What do I need to use this integration?

- A ThreatMon subscription. Risk posture, vulnerability intelligence, Digital Footprint and Sandbox need the matching ThreatMon modules; turn off the data streams of the modules you do not have.
- The **External API Key**. You find it in the ThreatMon dashboard under **Settings > Integrations > Settings**. It is a separate key from the IOC/Feed API Key.
- Outbound HTTPS access from the Elastic Agent to `external.threatmonit.io` on port 443.
- If IP allowlisting is enabled for your ThreatMon account, the public IP address of the host that runs the agent must be allowlisted. Send it to [support@threatmonit.io](mailto:support@threatmonit.io).
- MSSP accounts: the name of each customer, exactly as it is written in the ThreatMon dashboard.

## How do I deploy this integration?

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/docs/reference/fleet/install-elastic-agents). You can install only one Elastic Agent per host.

### Onboard and configure

1. In Kibana, go to **Management > Integrations**.
2. Search for **ThreatMon** and select it.
3. Select **Add ThreatMon**.
4. Paste the **External API Key**.
5. MSSP accounts: enter the **Customer Name**. Add one integration policy per customer. All customer policies use the same API key and share its budget, so divide the **Request Rate** of each data stream (advanced options) by the number of customer policies; for example with four customers, alarms 0.075 and Digital Footprint 0.1.
6. Turn off the data streams of the ThreatMon modules that are not in your subscription.
7. Keep the default intervals, or adjust them. For vulnerability intelligence, choose the **CVE Source** (`subscribed` or `all`) and, optionally, a **CVSS Severity**. For Digital Footprint, you can limit the **Asset Types**. For alarms, the advanced settings filter by **Severities**, **Categories**, **Excluded Categories**, **Subcategories** and **Statuses** (names are not case-sensitive). Leave **Statuses** empty if you use the workflows: with a filter, Elastic does not see an alarm that is closed in ThreatMon.
8. Save the integration.

### Validation

1. In Kibana, go to **Analytics > Dashboards** and open the **[Logs ThreatMon]** dashboards. The alarms of the initial interval appear within a few minutes; a large account takes longer, at 3 alarms per second. The first Digital Footprint inventory reads 4 assets per second: about 10 minutes for 2,500 assets.
2. In Elastic Security, go to **Explore > Hosts > External alerts** and filter on `event.module: threatmon`, or open **Discover** on the `logs-threatmon.*` data streams.
3. If a dashboard stays empty, look at its last section, **Collection errors**: it lists the requests to ThreatMon that failed and why (see the table below).

## Troubleshooting

| `error.message` | Cause and fix |
| --- | --- |
| `the External API Key was rejected` (HTTP 403) | The key is wrong, was renewed, or is the IOC/Feed API Key. Copy the External API Key again from **Settings > Integrations > Settings**. With a Customer Name, the name may also be wrong: it is case-sensitive. If only one data stream fails while the others work, its ThreatMon module may not be in your subscription: turn the data stream off. |
| `the public IP address of this agent is not allowlisted` (HTTP 403) | Your ThreatMon account uses IP allowlisting. Send the public IP address of the agent host to support@threatmonit.io. |
| `the request was blocked by Cloudflare (error 1010)` | A proxy rewrote the request. Let it pass requests to `external.threatmonit.io` unchanged. |
| `unknown path or missing key` (HTTP 401) | The External API URL is wrong. It must not end with `/v1`. |
| `429 Too Many Requests` | Another client uses the same External API Key heavily. The agent retries with backoff, and the next interval continues where it stopped. |
| `the request was rejected; the window starts again at the next interval` | Vulnerability intelligence: ThreatMon rejected the request, for example an expired page cursor. The next interval starts the window again. The window is never longer than 365 days. |
| `Unknown Digital Footprint asset type` | Digital Footprint: an **Asset Types** value is misspelled. Use the names listed in the setting. |

No sandbox documents and no error: the first run reads only the submissions that finished within the **Initial Interval** (30 days by default). Later runs continue from the last run, so a larger value has an effect only on a new integration policy.

For help with ThreatMon, contact [support@threatmonit.io](mailto:support@threatmonit.io).

## Performance and scaling

- Alarms: a quiet interval makes one request: the lookback window re-reads the last 30 minutes of changes. Each request returns 10 alarms. **Maximum Pages Per Interval** (1000 by default) caps the requests in one interval; the rest is read in the next interval.
- ThreatMon sometimes refreshes the change date of many old alarms without changing them. They are read again and stored as new versions; the latest index still holds one document per alarm.
- Risk posture makes 4 requests per interval.
- Digital Footprint reads the whole inventory at every interval, so keep the interval at a day or longer for large accounts. **Maximum Pages Per Interval** (5000 by default) caps the requests.
- Sandbox makes one request for the submission list and one per page of results of each new submission.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### alert

The `alert` data stream collects ThreatMon alarms from the ThreatMon External API.

#### Example

An example event for `alert` looks as following:

```json
{
    "@timestamp": "2022-03-25T16:49:37.020Z",
    "agent": {
        "ephemeral_id": "c9a09989-1576-41ed-91b8-3ebb71fbe64d",
        "id": "367fff42-804a-4ece-8381-a0d2461fc0c6",
        "name": "elastic-agent-21213",
        "type": "filebeat",
        "version": "9.5.7"
    },
    "data_stream": {
        "dataset": "threatmon.alert",
        "namespace": "74503",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "367fff42-804a-4ece-8381-a0d2461fc0c6",
        "snapshot": false,
        "version": "9.5.7"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "threat"
        ],
        "dataset": "threatmon.alert",
        "id": "900010",
        "ingested": "2026-11-28T22:27:07Z",
        "kind": "alert",
        "module": "threatmon",
        "original": "{\"alarmCode\":900010,\"alarmDate\":\"2022-03-25T16:49:37.020689Z\",\"alarmType\":\"Misconfiguration Detected\",\"category\":\"Attack Surface Intelligence\",\"description\":\"According to the ThreatMonIT’s Active/Passive Scan, your asset seemt to allow risky HTTP methods such as PUT, TRACE, DELETE. Web servers accepting these HTTP methods could allow an attacker to gain full control over the server. ​\",\"details\":[{\"Asset\":\"host.example.com\",\"Detail\":\"Sample finding text.\",\"Port\":\"443\",\"Protocol\":\"TCP\",\"Screenshot\":\"https://screenshots.example.com/00000000-0000-4000-8000-000000000001.png\",\"findingId\":1000025}],\"items\":[[{\"key\":\"Asset\",\"value\":\"host.example.com\"},{\"key\":\"Screenshot\",\"value\":\"https://screenshots.example.com/00000000-0000-4000-8000-000000000001.png\"},{\"key\":\"Port\",\"value\":\"443\"},{\"key\":\"Protocol\",\"value\":\"TCP\"},{\"key\":\"Detail\",\"value\":\"Sample finding text.\"}]],\"lastUpdateDate\":\"2026-11-28T08:19:03.123465Z\",\"mitigation\":\"Please configure your web server to disallow risky methods according to the vendor’s documentation.  See Also: https://owasp.org/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods  https://docs.vmware.com/en/vRealize-Operations-Manager/8.4/com.vmware.vcom.core.doc/GUID-3203FD34-415E-49C3-A86F-39DADDE0FD06.html  https://techcommunity.microsoft.com/t5/iis-support-blog/http-track-and-trace-verbs/ba-p/784482 ​\",\"severity\":\"High\",\"source\":\"THREATMONIT ADVANCED SCANNER\",\"status\":\"In Progress\",\"subCategory\":\"Security Misconfiguration\",\"title\":\"Misconfiguration Detected: Risky HTTP Method\"}",
        "reason": "Misconfiguration Detected",
        "risk_score": 73,
        "severity": 73,
        "type": [
            "indicator"
        ]
    },
    "input": {
        "type": "cel"
    },
    "labels": {
        "is_transform_source": "true"
    },
    "message": "Misconfiguration Detected: Risky HTTP Method",
    "observer": {
        "product": "ThreatMon",
        "vendor": "ThreatMon"
    },
    "related": {
        "hosts": [
            "host.example.com"
        ]
    },
    "rule": {
        "category": "Security Misconfiguration",
        "description": "According to the ThreatMonIT’s Active/Passive Scan, your asset seemt to allow risky HTTP methods such as PUT, TRACE, DELETE. Web servers accepting these HTTP methods could allow an attacker to gain full control over the server. ​",
        "name": "Misconfiguration Detected: Risky HTTP Method",
        "ruleset": "Attack Surface Intelligence"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "threatmon-alert"
    ],
    "threatmon": {
        "alert": {
            "code": 900010,
            "finding_ids": 1000025,
            "findings": {
                "Asset": "host.example.com",
                "Detail": "Sample finding text.",
                "Port": "443",
                "Protocol": "TCP",
                "Screenshot": "https://screenshots.example.com/00000000-0000-4000-8000-000000000001.png",
                "findingId": 1000025
            },
            "items": {
                "Asset": "host.example.com",
                "Detail": "Sample finding text.",
                "Port": "443",
                "Protocol": "TCP",
                "Screenshot": "https://screenshots.example.com/00000000-0000-4000-8000-000000000001.png"
            },
            "last_update_date": "2026-11-28T08:19:03.123Z",
            "mitigation": "Please configure your web server to disallow risky methods according to the vendor’s documentation.  See Also: https://owasp.org/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods  https://docs.vmware.com/en/vRealize-Operations-Manager/8.4/com.vmware.vcom.core.doc/GUID-3203FD34-415E-49C3-A86F-39DADDE0FD06.html  https://techcommunity.microsoft.com/t5/iis-support-blog/http-track-and-trace-verbs/ba-p/784482 ​",
            "severity": "High",
            "source": "THREATMONIT ADVANCED SCANNER",
            "status": "In Progress"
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
| event.url | URL linking to an external system to continue investigation of this event. This URL links to another system where in-depth investigation of the specific occurrence of this event can take place. Alert events, indicated by `event.kind:alert`, are a common use case for this field. | keyword |
| input.type | Type of Filebeat input. | keyword |
| labels.is_transform_source | Indicates whether an alarm is in the raw source data stream, or in the latest destination index. | constant_keyword |
| threatmon.alert.code | The alarm code (Alert Code in the ThreatMon dashboard). It identifies the alarm, and status updates use it. | long |
| threatmon.alert.customer_name | MSSP accounts, the customer (sub company) the alarm belongs to. | keyword |
| threatmon.alert.finding_ids | The IDs of the findings of the alarm. Takedown and data removal requests use them. | long |
| threatmon.alert.findings | The findings of the alarm, one object per finding, with keys that depend on the alarm type (Asset, URL, Username, Source, findingId...). Passwords, tokens, cookies, API keys, CVV codes and card numbers are masked unless masking was turned off. | flattened |
| threatmon.alert.items | The findings as ThreatMon displays them, one object per finding. | flattened |
| threatmon.alert.last_update_date | When the alarm last changed in ThreatMon. | date |
| threatmon.alert.mitigation | The recommended actions. | match_only_text |
| threatmon.alert.screenshots | The names of the screenshots of the alarm (the SCREENSHOT values of the findings). The workflow "ThreatMon - Attach screenshots" reads them from GET /v1/screenshot. | keyword |
| threatmon.alert.severity | The ThreatMon severity (Critical, High, Medium, Low, Information). | keyword |
| threatmon.alert.source | The ThreatMon module or source that raised the alarm. | keyword |
| threatmon.alert.status | The ThreatMon status (Open, In Progress, Resolved, Ignore, False Positive). | keyword |
| vulnerability.id | The identification (ID) is the number portion of a vulnerability entry. It includes a unique identification number for the vulnerability. For example (https://cve.mitre.org/about/faqs.html#what_is_cve_id) | keyword |


### risk

The `risk` data stream collects the ThreatMon risk score, module scores and alarm statistics.

#### Example

An example event for `risk` looks as following:

```json
{
    "@timestamp": "2026-11-28T22:28:47.927Z",
    "agent": {
        "ephemeral_id": "b1f25b47-662b-49a1-b32b-af1e60bf881c",
        "id": "278fa82c-a927-48e2-a21c-5c47cc14a35a",
        "name": "elastic-agent-14062",
        "type": "filebeat",
        "version": "9.5.7"
    },
    "data_stream": {
        "dataset": "threatmon.risk",
        "namespace": "81961",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "278fa82c-a927-48e2-a21c-5c47cc14a35a",
        "snapshot": false,
        "version": "9.5.7"
    },
    "event": {
        "agent_id_status": "verified",
        "dataset": "threatmon.risk",
        "ingested": "2026-11-28T22:28:48Z",
        "kind": "metric",
        "module": "threatmon",
        "original": "{\"alarm_category\":{\"Attack Surface Intelligence\":\"1809\",\"Brand Intelligence\":\"393\",\"Dark Web Intelligence\":\"218\",\"Strategic Intelligence\":\"722\",\"VIP Intelligence\":\"2437\"},\"alarm_severity\":{\"Critical\":\"2498\",\"High\":\"752\",\"Information\":\"755\",\"Low\":\"381\",\"Medium\":\"1193\"},\"alarm_status\":{\"False Positive\":\"28\",\"Ignore\":\"7\",\"In Progress\":\"4803\",\"Open\":\"30\",\"Resolved\":\"711\"},\"ciso\":{\"alertHeatmap\":[{\"severity\":\"Low\",\"status\":\"Open\",\"total\":2},{\"severity\":\"Medium\",\"status\":\"Open\",\"total\":14},{\"severity\":\"High\",\"status\":\"Open\",\"total\":5},{\"severity\":\"Critical\",\"status\":\"Open\",\"total\":8},{\"severity\":\"Information\",\"status\":\"Open\",\"total\":1},{\"severity\":\"Medium\",\"status\":\"Resolved\",\"total\":2},{\"severity\":\"High\",\"status\":\"Resolved\",\"total\":15},{\"severity\":\"Critical\",\"status\":\"Resolved\",\"total\":4},{\"severity\":\"Information\",\"status\":\"Resolved\",\"total\":690},{\"severity\":\"Low\",\"status\":\"In Progress\",\"total\":379},{\"severity\":\"Medium\",\"status\":\"In Progress\",\"total\":1173},{\"severity\":\"High\",\"status\":\"In Progress\",\"total\":701},{\"severity\":\"Critical\",\"status\":\"In Progress\",\"total\":2486},{\"severity\":\"Information\",\"status\":\"In Progress\",\"total\":64},{\"severity\":\"Medium\",\"status\":\"Ignore\",\"total\":2},{\"severity\":\"High\",\"status\":\"Ignore\",\"total\":5},{\"severity\":\"Medium\",\"status\":\"False Positive\",\"total\":2},{\"severity\":\"High\",\"status\":\"False Positive\",\"total\":26}],\"alertOverview\":[{\"category\":\"Attack Surface Intelligence\",\"status\":\"Open\",\"total\":21},{\"category\":\"Brand Intelligence\",\"status\":\"Open\",\"total\":4},{\"category\":\"Dark Web Intelligence\",\"status\":\"Open\",\"total\":5},{\"category\":\"Attack Surface Intelligence\",\"status\":\"Resolved\",\"total\":25},{\"category\":\"Brand Intelligence\",\"status\":\"Resolved\",\"total\":8},{\"category\":\"Dark Web Intelligence\",\"status\":\"Resolved\",\"total\":2},{\"category\":\"Strategic Intelligence\",\"status\":\"Resolved\",\"total\":676}],\"benchmark\":[{\"avgScore\":73.08695652173913,\"day\":\"Sunday\",\"score\":46},{\"avgScore\":74.50692520775624,\"day\":\"Monday\",\"score\":46},{\"avgScore\":73.30841121495327,\"day\":\"Tuesday\",\"score\":47},{\"avgScore\":73.00311526479751,\"day\":\"Wednesday\",\"score\":47},{\"avgScore\":73.54294478527608,\"day\":\"Thursday\",\"score\":47},{\"avgScore\":73.46646341463415,\"day\":\"Friday\",\"score\":47},{\"avgScore\":74.1355421686747,\"day\":\"Saturday\",\"score\":47}],\"highDemandAssets\":[{\"price\":\"$ 10.0\",\"title\":\"portal1.example.com\"},{\"price\":\"$ 1000\",\"title\":\"portal2.example.com\"},{\"price\":\"$10\",\"title\":\"portal3.example.com\"},{\"price\":null,\"title\":\"portal4.example.com\"},{\"price\":\"$10.0\",\"title\":\"portal5.example.com\"}],\"score\":{\"asGrade\":\"E\",\"asScore\":50,\"attackSurface\":true,\"brand\":true,\"brandGrade\":\"C\",\"brandScore\":78,\"darkWeb\":true,\"dwGrade\":\"F\",\"dwScore\":9,\"fGrade\":null,\"fScore\":0,\"fraud\":false,\"grade\":\"E\",\"grc\":true,\"grcGrade\":\"F\",\"grcScore\":25,\"report\":\"General Assessment\\nExample Corp presents a moderate risk landscape. Attack surface and dark web exposure drive the score; brand protection and threat intelligence are strong.\\n\\nRecommendations\\n- Rotate the credentials found in infostealer logs.\\n- Close the exposed management ports.\",\"scGrade\":\"D\",\"scScore\":58,\"score\":47,\"supplyChain\":true,\"surfaceWeb\":false,\"swGrade\":null,\"swScore\":0,\"threatIntel\":true,\"tiGrade\":\"A\",\"tiScore\":90},\"statistics\":{\"averageScore\":47,\"confidenceLevel\":100,\"confidenceLevelText\":\"Full Assurance\",\"criticalFindings\":2589,\"openAlert\":30,\"totalAlert\":5579},\"topAlerts\":[{\"title\":\"VIP/C-Level Machine Infected by Malware\",\"total\":2378},{\"title\":\"Regional Intelligence Detected: Dark Forum/Telegram\",\"total\":473},{\"title\":\"SSL Certificate Expiry Detected\",\"total\":451},{\"title\":\"Regional Intelligence Detected: Ransomware Activity\",\"total\":203},{\"title\":\"Suspicious Domain Detected\",\"total\":195},{\"title\":\"Misconfiguration Detected: TLS 1.0 Enabled\",\"total\":192},{\"title\":\"Misconfiguration Detected: Missing HTTP Security Header\",\"total\":149},{\"title\":\"Misconfiguration Detected: Browsable Web Directory\",\"total\":132},{\"title\":\"Domain Expiry Detected\",\"total\":123},{\"title\":\"Vulnerable Technology Detected: NGINX Version\",\"total\":105}],\"topAssets\":[{\"asset\":\"asset1.example.com\",\"total\":141},{\"asset\":\"asset2.example.com\",\"total\":44},{\"asset\":\"asset3.example.com\",\"total\":41},{\"asset\":\"asset4.example.com\",\"total\":38},{\"asset\":\"asset5.example.com\",\"total\":38},{\"asset\":\"asset6.example.com\",\"total\":37},{\"asset\":\"asset7.example.com\",\"total\":36},{\"asset\":\"asset8.example.com\",\"total\":33},{\"asset\":\"asset9.example.com\",\"total\":31},{\"asset\":\"asset10.example.com\",\"total\":29}],\"topCveAlerts\":[{\"brvs\":\"63.03\",\"cve\":\"CVE-2017-17382,CVE-2017-17427,CVE-2017-17428,CVE-2017-13098,CVE-2017-1000385,CVE-2017-13099,CVE-2016-6883,CVE-2012-5081,CVE-2017-6168\",\"cvss\":\"5.9\"},{\"brvs\":\"54.22\",\"cve\":\"CVE-2022-41741\",\"cvss\":\"7.0\"},{\"brvs\":\"57.18\",\"cve\":\"CVE-2026-35414\",\"cvss\":\"4.2\"},{\"brvs\":\"39.1\",\"cve\":\"CVE-2021-23017\",\"cvss\":\"7.7\"},{\"brvs\":\"55.12\",\"cve\":\"CVE-2021-3618\",\"cvss\":\"7.4\"},{\"brvs\":\"25.36\",\"cve\":\"CVE-2023-44487\",\"cvss\":\"7.5\"},{\"brvs\":\"62.52\",\"cve\":\"CVE-2022-41742\",\"cvss\":\"7.1\"},{\"brvs\":\"54.97\",\"cve\":\"CVE-2016-10735\",\"cvss\":\"6.1\"},{\"brvs\":\"54.96\",\"cve\":\"CVE-2018-14040\",\"cvss\":\"6.1\"},{\"brvs\":\"54.97\",\"cve\":\"CVE-2018-14042\",\"cvss\":\"6.1\"}],\"topTargetUsers\":[{\"title\":\"user1@example.com\",\"total\":23},{\"title\":\"user2@example.com\",\"total\":10},{\"title\":\"user3@example.com\",\"total\":5},{\"title\":\"user4@example.com\",\"total\":4},{\"title\":\"user5@example.com\",\"total\":4},{\"title\":\"user6@example.com\",\"total\":3},{\"title\":\"user7@example.com\",\"total\":3},{\"title\":\"user8@example.com\",\"total\":3},{\"title\":\"user9@example.com\",\"total\":2},{\"title\":\"user10@example.com\",\"total\":2}],\"topVulnerableTechnologies\":[{\"title\":\"NGINX Version\",\"total\":105},{\"title\":\"OpenSSH Version\",\"total\":59},{\"title\":\"Bootstrap Version\",\"total\":32},{\"title\":\"jQuery Version\",\"total\":23},{\"title\":\"Exim Version\",\"total\":13},{\"title\":\"Python Version\",\"total\":9},{\"title\":\"Apache HTTP Server Version\",\"total\":8},{\"title\":\"Mongodb Version\",\"total\":3},{\"title\":\"PHP Version\",\"total\":3},{\"title\":\"Adminer.PHP\",\"total\":3}]}}",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "observer": {
        "product": "ThreatMon",
        "vendor": "ThreatMon"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "threatmon-risk"
    ],
    "threatmon": {
        "risk": {
            "alarms": {
                "by_category": {
                    "attack_surface": 1809,
                    "brand": 393,
                    "dark_web": 218,
                    "strategic": 722,
                    "vip": 2437
                },
                "by_severity": {
                    "critical": 2498,
                    "high": 752,
                    "information": 755,
                    "low": 381,
                    "medium": 1193
                },
                "by_status": {
                    "false_positive": 28,
                    "ignore": 7,
                    "in_progress": 4803,
                    "open": 30,
                    "resolved": 711
                },
                "critical_findings": 2589,
                "open": 30,
                "total": 5579
            },
            "alert_heatmap": [
                {
                    "severity": "Low",
                    "status": "Open",
                    "total": 2
                },
                {
                    "severity": "Medium",
                    "status": "Open",
                    "total": 14
                },
                {
                    "severity": "High",
                    "status": "Open",
                    "total": 5
                },
                {
                    "severity": "Critical",
                    "status": "Open",
                    "total": 8
                },
                {
                    "severity": "Information",
                    "status": "Open",
                    "total": 1
                },
                {
                    "severity": "Medium",
                    "status": "Resolved",
                    "total": 2
                },
                {
                    "severity": "High",
                    "status": "Resolved",
                    "total": 15
                },
                {
                    "severity": "Critical",
                    "status": "Resolved",
                    "total": 4
                },
                {
                    "severity": "Information",
                    "status": "Resolved",
                    "total": 690
                },
                {
                    "severity": "Low",
                    "status": "In Progress",
                    "total": 379
                },
                {
                    "severity": "Medium",
                    "status": "In Progress",
                    "total": 1173
                },
                {
                    "severity": "High",
                    "status": "In Progress",
                    "total": 701
                },
                {
                    "severity": "Critical",
                    "status": "In Progress",
                    "total": 2486
                },
                {
                    "severity": "Information",
                    "status": "In Progress",
                    "total": 64
                },
                {
                    "severity": "Medium",
                    "status": "Ignore",
                    "total": 2
                },
                {
                    "severity": "High",
                    "status": "Ignore",
                    "total": 5
                },
                {
                    "severity": "Medium",
                    "status": "False Positive",
                    "total": 2
                },
                {
                    "severity": "High",
                    "status": "False Positive",
                    "total": 26
                }
            ],
            "alert_overview": [
                {
                    "category": "Attack Surface Intelligence",
                    "status": "Open",
                    "total": 21
                },
                {
                    "category": "Brand Intelligence",
                    "status": "Open",
                    "total": 4
                },
                {
                    "category": "Dark Web Intelligence",
                    "status": "Open",
                    "total": 5
                },
                {
                    "category": "Attack Surface Intelligence",
                    "status": "Resolved",
                    "total": 25
                },
                {
                    "category": "Brand Intelligence",
                    "status": "Resolved",
                    "total": 8
                },
                {
                    "category": "Dark Web Intelligence",
                    "status": "Resolved",
                    "total": 2
                },
                {
                    "category": "Strategic Intelligence",
                    "status": "Resolved",
                    "total": 676
                }
            ],
            "average_score": 47,
            "benchmark": [
                {
                    "avgScore": 73.08695652173913,
                    "day": "Sunday",
                    "score": 46
                },
                {
                    "avgScore": 74.50692520775624,
                    "day": "Monday",
                    "score": 46
                },
                {
                    "avgScore": 73.30841121495327,
                    "day": "Tuesday",
                    "score": 47
                },
                {
                    "avgScore": 73.00311526479751,
                    "day": "Wednesday",
                    "score": 47
                },
                {
                    "avgScore": 73.54294478527608,
                    "day": "Thursday",
                    "score": 47
                },
                {
                    "avgScore": 73.46646341463415,
                    "day": "Friday",
                    "score": 47
                },
                {
                    "avgScore": 74.1355421686747,
                    "day": "Saturday",
                    "score": 47
                }
            ],
            "confidence_level": 100,
            "confidence_level_text": "Full Assurance",
            "grade": "E",
            "modules": {
                "attack_surface": {
                    "enabled": true,
                    "grade": "E",
                    "score": 50
                },
                "brand": {
                    "enabled": true,
                    "grade": "C",
                    "score": 78
                },
                "dark_web": {
                    "enabled": true,
                    "grade": "F",
                    "score": 9
                },
                "fraud": {
                    "enabled": false,
                    "score": 0
                },
                "grc": {
                    "enabled": true,
                    "grade": "F",
                    "score": 25
                },
                "supply_chain": {
                    "enabled": true,
                    "grade": "D",
                    "score": 58
                },
                "surface_web": {
                    "enabled": false,
                    "score": 0
                },
                "threat_intel": {
                    "enabled": true,
                    "grade": "A",
                    "score": 90
                }
            },
            "report": "General Assessment\nExample Corp presents a moderate risk landscape. Attack surface and dark web exposure drive the score; brand protection and threat intelligence are strong.\n\nRecommendations\n- Rotate the credentials found in infostealer logs.\n- Close the exposed management ports.",
            "score": 47,
            "top": {
                "alerts": {
                    "title": [
                        "VIP/C-Level Machine Infected by Malware",
                        "Regional Intelligence Detected: Dark Forum/Telegram",
                        "SSL Certificate Expiry Detected",
                        "Regional Intelligence Detected: Ransomware Activity",
                        "Suspicious Domain Detected",
                        "Misconfiguration Detected: TLS 1.0 Enabled",
                        "Misconfiguration Detected: Missing HTTP Security Header",
                        "Misconfiguration Detected: Browsable Web Directory",
                        "Domain Expiry Detected",
                        "Vulnerable Technology Detected: NGINX Version"
                    ],
                    "total": [
                        "2378",
                        "473",
                        "451",
                        "203",
                        "195",
                        "192",
                        "149",
                        "132",
                        "123",
                        "105"
                    ]
                },
                "assets": {
                    "asset": [
                        "asset1.example.com",
                        "asset2.example.com",
                        "asset3.example.com",
                        "asset4.example.com",
                        "asset5.example.com",
                        "asset6.example.com",
                        "asset7.example.com",
                        "asset8.example.com",
                        "asset9.example.com",
                        "asset10.example.com"
                    ],
                    "total": [
                        "141",
                        "44",
                        "41",
                        "38",
                        "38",
                        "37",
                        "36",
                        "33",
                        "31",
                        "29"
                    ]
                },
                "cve_alerts": {
                    "brvs": [
                        "63.03",
                        "54.22",
                        "57.18",
                        "39.1",
                        "55.12",
                        "25.36",
                        "62.52",
                        "54.97",
                        "54.96",
                        "54.97"
                    ],
                    "cve": [
                        "CVE-2017-17382,CVE-2017-17427,CVE-2017-17428,CVE-2017-13098,CVE-2017-1000385,CVE-2017-13099,CVE-2016-6883,CVE-2012-5081,CVE-2017-6168",
                        "CVE-2022-41741",
                        "CVE-2026-35414",
                        "CVE-2021-23017",
                        "CVE-2021-3618",
                        "CVE-2023-44487",
                        "CVE-2022-41742",
                        "CVE-2016-10735",
                        "CVE-2018-14040",
                        "CVE-2018-14042"
                    ],
                    "cvss": [
                        "5.9",
                        "7.0",
                        "4.2",
                        "7.7",
                        "7.4",
                        "7.5",
                        "7.1",
                        "6.1",
                        "6.1",
                        "6.1"
                    ]
                },
                "high_demand_assets": {
                    "price": [
                        "$ 10.0",
                        "$ 1000",
                        "$10",
                        "$10.0"
                    ],
                    "title": [
                        "portal1.example.com",
                        "portal2.example.com",
                        "portal3.example.com",
                        "portal4.example.com",
                        "portal5.example.com"
                    ]
                },
                "target_users": {
                    "title": [
                        "user1@example.com",
                        "user2@example.com",
                        "user3@example.com",
                        "user4@example.com",
                        "user5@example.com",
                        "user6@example.com",
                        "user7@example.com",
                        "user8@example.com",
                        "user9@example.com",
                        "user10@example.com"
                    ],
                    "total": [
                        "23",
                        "10",
                        "5",
                        "4",
                        "4",
                        "3",
                        "3",
                        "3",
                        "2",
                        "2"
                    ]
                },
                "vulnerable_technologies": {
                    "title": [
                        "NGINX Version",
                        "OpenSSH Version",
                        "Bootstrap Version",
                        "jQuery Version",
                        "Exim Version",
                        "Python Version",
                        "Apache HTTP Server Version",
                        "Mongodb Version",
                        "PHP Version",
                        "Adminer.PHP"
                    ],
                    "total": [
                        "105",
                        "59",
                        "32",
                        "23",
                        "13",
                        "9",
                        "8",
                        "3",
                        "3",
                        "3"
                    ]
                }
            }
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
| threatmon.risk.alarms.by_category | Alarm count per category (attack_surface, brand, dark_web, strategic, vip). | object |
| threatmon.risk.alarms.by_severity | Alarm count per severity (critical, high, medium, low, information). | object |
| threatmon.risk.alarms.by_status | Alarm count per status (open, in_progress, resolved, ignore, false_positive). | object |
| threatmon.risk.alarms.critical_findings | Critical findings. | long |
| threatmon.risk.alarms.open | Open alarms. | long |
| threatmon.risk.alarms.total | All alarms of the company. | long |
| threatmon.risk.alert_heatmap | Alarm counts by status and severity. | flattened |
| threatmon.risk.alert_overview | Open and resolved alarm counts per category. | flattened |
| threatmon.risk.average_score | The average score of the company. | float |
| threatmon.risk.benchmark | The score of the last 7 days next to the platform average. | flattened |
| threatmon.risk.confidence_level | How complete the data behind the score is, 0 to 100. | long |
| threatmon.risk.confidence_level_text | The confidence level as text, for example `Full Assurance`. | keyword |
| threatmon.risk.customer_name | MSSP accounts, the customer (sub company) the snapshot belongs to. | keyword |
| threatmon.risk.grade | The grade of the Brainify Risk Score, A to F. | keyword |
| threatmon.risk.modules.attack_surface.enabled | Whether the module is active for the company. | boolean |
| threatmon.risk.modules.attack_surface.grade | The module grade, A to F. | keyword |
| threatmon.risk.modules.attack_surface.score | The module score, 0 to 100. | float |
| threatmon.risk.modules.brand.enabled | Whether the module is active for the company. | boolean |
| threatmon.risk.modules.brand.grade | The module grade, A to F. | keyword |
| threatmon.risk.modules.brand.score | The module score, 0 to 100. | float |
| threatmon.risk.modules.dark_web.enabled | Whether the module is active for the company. | boolean |
| threatmon.risk.modules.dark_web.grade | The module grade, A to F. | keyword |
| threatmon.risk.modules.dark_web.score | The module score, 0 to 100. | float |
| threatmon.risk.modules.fraud.enabled | Whether the module is active for the company. | boolean |
| threatmon.risk.modules.fraud.grade | The module grade, A to F. | keyword |
| threatmon.risk.modules.fraud.score | The module score, 0 to 100. | float |
| threatmon.risk.modules.grc.enabled | Whether the module is active for the company. | boolean |
| threatmon.risk.modules.grc.grade | The module grade, A to F. | keyword |
| threatmon.risk.modules.grc.score | The module score, 0 to 100. | float |
| threatmon.risk.modules.supply_chain.enabled | Whether the module is active for the company. | boolean |
| threatmon.risk.modules.supply_chain.grade | The module grade, A to F. | keyword |
| threatmon.risk.modules.supply_chain.score | The module score, 0 to 100. | float |
| threatmon.risk.modules.surface_web.enabled | Whether the module is active for the company. | boolean |
| threatmon.risk.modules.surface_web.grade | The module grade, A to F. | keyword |
| threatmon.risk.modules.surface_web.score | The module score, 0 to 100. | float |
| threatmon.risk.modules.threat_intel.enabled | Whether the module is active for the company. | boolean |
| threatmon.risk.modules.threat_intel.grade | The module grade, A to F. | keyword |
| threatmon.risk.modules.threat_intel.score | The module score, 0 to 100. | float |
| threatmon.risk.report | The Strategic AI Insights report, in Markdown. | match_only_text |
| threatmon.risk.score | The Brainify Risk Score of the company, 0 to 100 (higher is better). | float |
| threatmon.risk.top | The top 10 lists of the CISO Dashboard (alerts, assets, cve_alerts, target_users, vulnerable_technologies, high_demand_assets). | flattened |


### vulnerability

The `vulnerability` data stream collects CVEs from ThreatMon Vulnerability Knowledge.

#### Example

An example event for `vulnerability` looks as following:

```json
{
    "@timestamp": "2026-09-01T15:10:18.769Z",
    "agent": {
        "ephemeral_id": "b1758068-1df9-4180-8cef-c8684c9a2d11",
        "id": "edddbecc-3559-4ccb-a390-69317e9c5bed",
        "name": "elastic-agent-32998",
        "type": "filebeat",
        "version": "9.5.7"
    },
    "data_stream": {
        "dataset": "threatmon.vulnerability",
        "namespace": "51279",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "edddbecc-3559-4ccb-a390-69317e9c5bed",
        "snapshot": false,
        "version": "9.5.7"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "vulnerability"
        ],
        "dataset": "threatmon.vulnerability",
        "id": "CVE-2026-81764",
        "ingested": "2026-11-28T22:30:20Z",
        "kind": "enrichment",
        "module": "threatmon",
        "original": "{\"addedAt\":\"2026-08-31T21:05:45.125902Z\",\"affectedAssets\":{\"confirmedCount\":0,\"potentiallyCount\":16,\"totalCount\":16},\"brvs\":71.46,\"cve\":\"CVE-2026-81764\",\"cvssV2\":null,\"cvssV3\":7.1,\"cvssV3_1\":7.1,\"cvssV4\":null,\"cweId\":\"CWE-79\",\"epss\":0.00251,\"exploit\":false,\"hasPoc\":false,\"knownRansomwareCampaignUse\":null,\"lastUpdateDate\":\"2026-09-01T15:10:18.769504Z\",\"publishedAt\":\"2026-08-31T20:30:49.689Z\",\"references\":[{\"source\":\"audit@patchstack.com\",\"url\":\"https://patchstack.com/database/wordpress/plugin/email-essentials/vulnerability/wordpress-email-essentials-plugin-6-0-6-cross-site-scripting-xss-vulnerability?_s_id=cve\"}],\"riskScore\":10.67,\"severity\":\"HIGH\",\"severityV2\":null,\"severityV3\":\"HIGH\",\"severityV3_1\":\"HIGH\",\"severityV4\":null,\"subscribedProducts\":[{\"external\":false,\"internal\":true,\"product\":\"email_essentials\",\"vendor\":\"acato\"}],\"summary\":\"Unauthenticated Cross Site Scripting (XSS) in Email Essentials \\u003c= 6.0.6 versions.\",\"tmvs\":89.33,\"trendScore\":null,\"trendStatus\":null,\"trending\":false,\"updatedAt\":\"2026-09-01T14:41:34.019Z\",\"vendors\":{\"acato\":[\"email_essentials\"],\"wordpress\":[\"wordpress\"]}}",
        "risk_score": 71.46,
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "labels": {
        "is_transform_source": "true"
    },
    "observer": {
        "product": "ThreatMon Vulnerability Knowledge",
        "vendor": "ThreatMon"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "threatmon-vulnerability"
    ],
    "threatmon": {
        "vulnerability": {
            "added_at": "2026-08-31T21:05:45.125Z",
            "affected_assets": {
                "confirmed": 0,
                "potentially": 16,
                "total": 16
            },
            "brvs": 71.46,
            "cvss": {
                "v3": {
                    "score": 7.1,
                    "severity": "HIGH"
                },
                "v3_1": {
                    "score": 7.1,
                    "severity": "HIGH"
                }
            },
            "cwe_id": "CWE-79",
            "epss": 0.00251,
            "exploit": false,
            "has_poc": false,
            "last_update_date": "2026-09-01T15:10:18.769Z",
            "products": [
                "wordpress:wordpress",
                "acato:email_essentials"
            ],
            "published_at": "2026-08-31T20:30:49.689Z",
            "risk_score": 10.67,
            "source": "subscribed",
            "subscribed_products": "acato:email_essentials",
            "tmvs": 89.33,
            "trending": false,
            "updated_at": "2026-09-01T14:41:34.019Z",
            "vendors": [
                "wordpress",
                "acato"
            ]
        }
    },
    "vulnerability": {
        "classification": "CVSS",
        "description": "Unauthenticated Cross Site Scripting (XSS) in Email Essentials <= 6.0.6 versions.",
        "enumeration": "CVE",
        "id": "CVE-2026-81764",
        "reference": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-81764",
            "https://patchstack.com/database/wordpress/plugin/email-essentials/vulnerability/wordpress-email-essentials-plugin-6-0-6-cross-site-scripting-xss-vulnerability?_s_id=cve"
        ],
        "score": {
            "base": 7.1,
            "version": "3.1"
        },
        "severity": "High"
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
| labels.is_transform_source | Indicates whether a CVE is in the raw source data stream, or in the latest destination index. | constant_keyword |
| threatmon.vulnerability.added_at | When ThreatMon added the CVE. | date |
| threatmon.vulnerability.affected_assets.confirmed | Assets confirmed as affected. | long |
| threatmon.vulnerability.affected_assets.potentially | Assets potentially affected. | long |
| threatmon.vulnerability.affected_assets.total | All affected assets. | long |
| threatmon.vulnerability.brvs | The Brainify Risk Vulnerability Score, the risk of this CVE for the company. Empty when not calculated. | float |
| threatmon.vulnerability.customer_name | MSSP accounts, the customer (sub company) the CVE was read for. | keyword |
| threatmon.vulnerability.cvss.v2.score | CVSS 2.0 base score. | float |
| threatmon.vulnerability.cvss.v2.severity | CVSS 2.0 severity. | keyword |
| threatmon.vulnerability.cvss.v3.score | CVSS 3.0 base score. | float |
| threatmon.vulnerability.cvss.v3.severity | CVSS 3.0 severity. | keyword |
| threatmon.vulnerability.cvss.v3_1.score | CVSS 3.1 base score. | float |
| threatmon.vulnerability.cvss.v3_1.severity | CVSS 3.1 severity. | keyword |
| threatmon.vulnerability.cvss.v4.score | CVSS 4.0 base score. | float |
| threatmon.vulnerability.cvss.v4.severity | CVSS 4.0 severity. | keyword |
| threatmon.vulnerability.cwe_id | The CWE of the vulnerability, for example `CWE-79`. | keyword |
| threatmon.vulnerability.epss | The EPSS exploit probability, 0 to 1. | float |
| threatmon.vulnerability.exploit | Whether a known exploit exists. | boolean |
| threatmon.vulnerability.has_poc | Whether a public proof of concept exists. | boolean |
| threatmon.vulnerability.known_ransomware_campaign_use | Use in ransomware campaigns, as CISA KEV reports it (`Known`, `Unknown`). | keyword |
| threatmon.vulnerability.last_update_date | When the CVE last changed in ThreatMon (scores included). | date |
| threatmon.vulnerability.products | The affected products as `vendor:product` (CPE names). | keyword |
| threatmon.vulnerability.published_at | When the CVE was published at the source. | date |
| threatmon.vulnerability.risk_score | The risk score of the CVE for the subscribed products. | float |
| threatmon.vulnerability.source | Where the CVE was read from, `subscribed` (the company's product subscriptions) or `all`. | keyword |
| threatmon.vulnerability.subscribed_products | The products of the company subscriptions that the CVE matched, as `vendor:product`. | keyword |
| threatmon.vulnerability.tmvs | The ThreatMon Vulnerability Score, 0 to 100. | float |
| threatmon.vulnerability.trend_score | The trend score of the CVE. | float |
| threatmon.vulnerability.trend_status | The trend status of the CVE. | keyword |
| threatmon.vulnerability.trending | Whether the CVE is trending in public discussion. | boolean |
| threatmon.vulnerability.updated_at | When the CVE was last modified at the source. | date |
| threatmon.vulnerability.vendors | The affected vendors (CPE vendor names). | keyword |
| vulnerability.classification | The classification of the vulnerability scoring system. For example (https://www.first.org/cvss/) | keyword |
| vulnerability.description | The description of the vulnerability that provides additional context of the vulnerability. For example (https://cve.mitre.org/about/faqs.html#cve_entry_descriptions_created) | keyword |
| vulnerability.description.text | Multi-field of `vulnerability.description`. | match_only_text |
| vulnerability.enumeration | The type of identifier used for this vulnerability. For example (https://cve.mitre.org/about/) | keyword |
| vulnerability.id | The identification (ID) is the number portion of a vulnerability entry. It includes a unique identification number for the vulnerability. For example (https://cve.mitre.org/about/faqs.html#what_is_cve_id) | keyword |
| vulnerability.reference | A resource that provides additional information, context, and mitigations for the identified vulnerability. | keyword |
| vulnerability.score.base | Scores can range from 0.0 to 10.0, with 10.0 being the most severe. Base scores cover an assessment for exploitability metrics (attack vector, complexity, privileges, and user interaction), impact metrics (confidentiality, integrity, and availability), and scope. For example (https://www.first.org/cvss/specification-document) | float |
| vulnerability.score.version | The National Vulnerability Database (NVD) provides qualitative severity rankings of "Low", "Medium", and "High" for CVSS v2.0 base score ranges in addition to the severity ratings for CVSS v3.0 as they are defined in the CVSS v3.0 specification. CVSS is owned and managed by FIRST.Org, Inc. (FIRST), a US-based non-profit organization, whose mission is to help computer security incident response teams across the world. For example (https://nvd.nist.gov/vuln-metrics/cvss) | keyword |
| vulnerability.severity | The severity of the vulnerability can help with metrics and internal prioritization regarding remediation. For example (https://nvd.nist.gov/vuln-metrics/cvss) | keyword |


### asset

The `asset` data stream collects the ThreatMon Digital Footprint inventory.

#### Example

An example event for `asset` looks as following:

```json
{
    "@timestamp": "2026-11-28T22:27:47.059Z",
    "agent": {
        "ephemeral_id": "00ecb418-be9a-41ab-8fb5-7b576c429305",
        "id": "176281de-3989-4bca-b620-71c7f39b42b6",
        "name": "elastic-agent-60150",
        "type": "filebeat",
        "version": "9.5.7"
    },
    "data_stream": {
        "dataset": "threatmon.asset",
        "namespace": "74137",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "176281de-3989-4bca-b620-71c7f39b42b6",
        "snapshot": false,
        "version": "9.5.7"
    },
    "entity": {
        "id": "threatmon:ip:203.0.113.1",
        "last_seen_timestamp": "2026-11-28T22:27:47.059Z",
        "name": "203.0.113.1",
        "source": "threatmon",
        "sub_type": "ip",
        "type": [
            "host"
        ]
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "host"
        ],
        "dataset": "threatmon.asset",
        "ingested": "2026-11-28T22:27:51Z",
        "kind": "asset",
        "module": "threatmon",
        "original": "{\"asnSystemOrganization\":null,\"countryName\":\"BELGIUM\",\"ip\":\"203.0.113.1\",\"monitor\":true,\"organizationName\":\"Example Hosting Ltd\",\"reverseDnss\":\"host-2.example.net\",\"serviceProvider\":null,\"source\":\"COMPANY OWN ASSET\",\"tags\":[]}",
        "type": [
            "info"
        ]
    },
    "host": {
        "id": "threatmon:ip:203.0.113.1",
        "ip": [
            "203.0.113.1"
        ],
        "name": "203.0.113.1"
    },
    "input": {
        "type": "cel"
    },
    "labels": {
        "is_transform_source": "true"
    },
    "observer": {
        "product": "ThreatMon Digital Footprint",
        "vendor": "ThreatMon"
    },
    "related": {
        "ip": [
            "203.0.113.1"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "threatmon-asset"
    ],
    "threatmon": {
        "asset": {
            "country": "BELGIUM",
            "ips": "203.0.113.1",
            "kind": "ip",
            "monitor": true,
            "name": "203.0.113.1",
            "organization": "Example Hosting Ltd",
            "reverse_dns": "host-2.example.net",
            "source": "COMPANY OWN ASSET"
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
| entity.id | A unique identifier for the entity. When multiple identifiers exist, this should be the most stable and commonly used identifier that: 1) persists across the entity's lifecycle, 2) ensures uniqueness within its scope, 3) is commonly used for queries and correlation, and 4) is readily available in most observations (logs/events). For entities with dedicated field sets (for example, host, user), this value should match the corresponding \*.id field. Alternative identifiers (for example, ARNs values in AWS, URLs) can be preserved in the raw field. | keyword |
| entity.last_seen_timestamp | Indicates the date/time when this entity was last "seen," usually based upon the last event/log that is initiated by this entity. | date |
| entity.name | The name of the entity. The keyword field enables exact matches for filtering and aggregations, while the text field enables full-text search. For entities with dedicated field sets (for example, `host`), this field should mirrors the corresponding \*.name value. | keyword |
| entity.name.text | Multi-field of `entity.name`. | match_only_text |
| entity.source | The module or integration that provided this entity data (similar to event.module). | keyword |
| entity.sub_type | The specific type designation for the entity as defined by its provider or system. This field provides more granular classification than the type field. Examples: `aws_s3_bucket`, `gcp_cloud_storage_bucket`, `azure_blob_container` would all map to entity type `bucket`.  `hardware` , `virtual` , `container` , `node` , `cloud_instance` would all map to entity type `host`. | keyword |
| entity.type | A standardized high-level classification of the entity. This provides a normalized way to group similar entities across different providers or systems. Example values: `bucket`, `database`, `container`, `function`, `queue`, `host`, `user`, `application`, `session`, `cloud`, `orchestrator`, etc. If an entity is nested under a top-level namespace like `host` or `cloud`, or similar, its type array should include the matching value — for example, `host` or `cloud`. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| host.id | Unique host id. As hostname is not always unique, use values that are meaningful in your environment. Example: The current usage of `beat.name`. | keyword |
| host.ip | Host ip addresses. | ip |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| input.type | Type of Filebeat input. | keyword |
| labels.is_transform_source | Indicates whether an asset is in the raw source data stream, or in the latest destination index. | constant_keyword |
| threatmon.asset.asn_organization | The ASN organization of an IP address. | keyword |
| threatmon.asset.asset | The asset a technology was found on. | keyword |
| threatmon.asset.asset_type | The type of the asset a DNS record belongs to. | keyword |
| threatmon.asset.bucket_type | The type of a storage bucket, for example `Amazon S3`. | keyword |
| threatmon.asset.categories | The web categories of a domain or subdomain. | keyword |
| threatmon.asset.cloud_name | The cloud provider of a cloud asset. | keyword |
| threatmon.asset.cnames | The CNAMEs of a cloud subdomain. | keyword |
| threatmon.asset.country | The country of an IP address. | keyword |
| threatmon.asset.customer_name | MSSP accounts, the customer (sub company) the asset belongs to. | keyword |
| threatmon.asset.domain_type | The type of a domain, for example `Main`. | keyword |
| threatmon.asset.expiration_date | When the domain registration (WHOIS) or the certificate (SSL) expires. | date |
| threatmon.asset.file_name | A file found in a storage bucket. | keyword |
| threatmon.asset.file_size | The size of that file, as ThreatMon reports it (for example `581.30kB`). | keyword |
| threatmon.asset.grade | The SSL grade of a certificate. | keyword |
| threatmon.asset.ips | The IP addresses of the asset. | ip |
| threatmon.asset.is_login | Whether the website is a login page. | boolean |
| threatmon.asset.keyword | The keyword a storage bucket was found with. | keyword |
| threatmon.asset.kind | The asset type: ip, cloud_ip, domain, subdomain, cloud_subdomain, whois, website, ssl, technology, dns_record, bucket or bucket_file. | keyword |
| threatmon.asset.last_update_date | When the DNS record last changed. | date |
| threatmon.asset.monitor | Whether ThreatMon monitors the asset. | boolean |
| threatmon.asset.name | The asset (IP address, domain, URL, product, bucket name...). | keyword |
| threatmon.asset.organization | The organization of an IP address. | keyword |
| threatmon.asset.product | The technology (product) name. | keyword |
| threatmon.asset.product_version | The technology version. | keyword |
| threatmon.asset.protocols | The TLS protocols the asset offers. | keyword |
| threatmon.asset.record_id | The ThreatMon ID of the DNS record. | keyword |
| threatmon.asset.record_type | The DNS record type (A, AAAA, CNAME, MX, NS, TXT...). | keyword |
| threatmon.asset.record_value | The DNS record value. | keyword |
| threatmon.asset.registrant_email | The WHOIS registrant e-mail address. | keyword |
| threatmon.asset.registrant_name | The WHOIS registrant name. | keyword |
| threatmon.asset.reverse_dns | The reverse DNS names of the asset. | keyword |
| threatmon.asset.risk_score | The risk score of a domain or subdomain; above 0 the asset needs attention (for example a look-alike). | float |
| threatmon.asset.server_header | The Server header of a website. | keyword |
| threatmon.asset.service_provider | The service provider of an IP address. | keyword |
| threatmon.asset.source | How ThreatMon discovered the asset. | keyword |
| threatmon.asset.status_code | The HTTP status code of a website. | keyword |
| threatmon.asset.tags | The ThreatMon tags of the asset. | keyword |
| threatmon.asset.title | The title of a website. | keyword |
| threatmon.asset.url | The URL of a file found in a storage bucket. | keyword |
| threatmon.asset.vulnerable | Whether the TLS configuration has a known vulnerability. | boolean |
| tls.server.x509.issuer.common_name | List of common name (CN) of issuing certificate authority. | keyword |
| tls.server.x509.not_after | Time at which the certificate is no longer considered valid. | date |
| tls.server.x509.subject.common_name | List of common names (CN) of subject. | keyword |


### sandbox

The `sandbox` data stream collects ThreatMon Sandbox analysis results.

#### Example

An example event for `sandbox` looks as following:

```json
{
    "@timestamp": "2026-06-25T14:13:55.526Z",
    "agent": {
        "ephemeral_id": "9287da0b-6ff9-48f9-8a84-5a94a20d6cc5",
        "id": "12ec34ed-2598-4ce1-8c42-41632d7d64b2",
        "name": "elastic-agent-44078",
        "type": "filebeat",
        "version": "9.5.7"
    },
    "data_stream": {
        "dataset": "threatmon.sandbox",
        "namespace": "15181",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "12ec34ed-2598-4ce1-8c42-41632d7d64b2",
        "snapshot": false,
        "version": "9.5.7"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "malware",
            "file"
        ],
        "dataset": "threatmon.sandbox",
        "ingested": "2026-11-28T22:29:39Z",
        "kind": "event",
        "module": "threatmon",
        "severity": 73,
        "type": [
            "info"
        ]
    },
    "file": {
        "code_signature": {
            "exists": false
        },
        "extension": "msi",
        "hash": {
            "md5": "5362fa8c0065b57213fb7a452d7afd1f",
            "sha1": "58c666b4701679ab4104e5ccd65c1ab90192e61a",
            "sha256": "78090d843f41bddaf02a29cc29058fcaf46a1c70ebd0b179dd59314ab3e1934a"
        },
        "name": "sample-3.msi",
        "size": 26169344
    },
    "input": {
        "type": "cel"
    },
    "observer": {
        "product": "ThreatMon Sandbox",
        "vendor": "ThreatMon"
    },
    "related": {
        "hash": [
            "58c666b4701679ab4104e5ccd65c1ab90192e61a",
            "78090d843f41bddaf02a29cc29058fcaf46a1c70ebd0b179dd59314ab3e1934a",
            "5362fa8c0065b57213fb7a452d7afd1f"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "threatmon-sandbox"
    ],
    "threat": {
        "tactic": {
            "name": [
                "Execution",
                "Defense Evasion",
                "Privilege Escalation",
                "Command and Control"
            ]
        },
        "technique": {
            "id": [
                "T1059",
                "T1070",
                "T1548",
                "T1105"
            ],
            "name": [
                "Command and Scripting Interpreter",
                "Indicator Removal on Host",
                "Abuse Elevation Control Mechanism",
                "Ingress Tool Transfer"
            ]
        }
    },
    "threatmon": {
        "sandbox": {
            "behavior": {
                "file": {
                    "file_type": "38338560",
                    "filename": "sample-1",
                    "is_signed": "false",
                    "md5": "5362fa8c0065b57213fb7a452d7afd1f",
                    "sha256": "50f516040dedeb74682663d0ac6bf90df8db2210bc12518a03a119ffb7660670",
                    "signed": "false",
                    "signing_suspicious": "false",
                    "size_bytes": "26169344",
                    "size_human": "25.0 MB"
                },
                "indicators": {
                    "attack_id": [
                        "N/A",
                        "T1070",
                        "N/A"
                    ],
                    "attack_name": "Indicator Removal on Host",
                    "attack_tactic": "Defense Evasion",
                    "is_threat": [
                        "false",
                        "false",
                        "false"
                    ],
                    "md5": "df51b2cc4e3e40f458e76b1e49b392f7",
                    "rating": [
                        "7",
                        "7",
                        "2"
                    ],
                    "reason": [
                        "This file has invalid timestamps",
                        "This file has invalid timestamps",
                        "An overlay section (i.e. appended to the file) was identified."
                    ],
                    "severity": "low",
                    "sha256": "66da2018bea43b923677dd13dd88cbf7db37b3fa071ad6a6581efc4e896d2d63",
                    "source": [
                        "Static",
                        "dynamic",
                        "Static"
                    ],
                    "sub_id": "006",
                    "sub_name": [
                        "N/A",
                        "Timestomp",
                        "N/A"
                    ],
                    "threat": [
                        "false",
                        "false",
                        "false"
                    ]
                },
                "llm_summary": {
                    "brief_overview": "Synthetic analysis text for the test fixture.",
                    "key_highlights": "Synthetic analysis text for the test fixture."
                },
                "meta": {
                    "analysis_end": "2026-06-25 14:26:53 UTC",
                    "analysis_start": "2026-06-25 14:18:32 UTC",
                    "device_name": "FSA000000000002",
                    "device_serial": "FSA000000000002",
                    "firmware_version": "v5.0.5 build0141 (GA)",
                    "job_id": "82ee0940a8fe68689ff",
                    "submission_method": "rpc_largefile_submission",
                    "vm_reason": "Forced dynamic scan on Suspicious and Malicious jobs detected by AV/Static Scan",
                    "vm_type": "CloudVM"
                },
                "mitre": {
                    "T1059": {
                        "hits": "1",
                        "name": "Command and Scripting Interpreter",
                        "severity": "low",
                        "tactic": "Execution",
                        "technique_id": "T1059"
                    },
                    "T1070": {
                        "hits": "1",
                        "name": "Indicator Removal on Host",
                        "severity": "low",
                        "tactic": "Defense Evasion",
                        "technique_id": "T1070"
                    },
                    "T1105": {
                        "hits": "1",
                        "name": "Ingress Tool Transfer",
                        "severity": "low",
                        "tactic": "Command and Control",
                        "technique_id": "T1105"
                    },
                    "T1548": {
                        "hits": "3",
                        "name": "Abuse Elevation Control Mechanism",
                        "severity": "medium",
                        "tactic": "Privilege Escalation",
                        "technique_id": "T1548"
                    }
                },
                "net_nodes": {
                    "category": [
                        "Information Technology",
                        "Unrated",
                        "Information Technology",
                        "Information Technology",
                        "Unrated",
                        "Information Technology",
                        "Information Technology",
                        "Information Technology",
                        "Unrated",
                        "Information Technology",
                        "Information Technology",
                        "Unrated",
                        "Information and Computer Security",
                        "Information Technology",
                        "Information and Computer Security",
                        "Information Technology",
                        "Unrated",
                        "Information Technology",
                        "Content Servers",
                        "Information Technology",
                        "Content Servers",
                        "Information Technology",
                        "Information Technology",
                        "Information Technology",
                        "Information Technology",
                        "Information Technology",
                        "Search Engines and Portals",
                        "Information Technology",
                        "Information Technology",
                        "Information and Computer Security"
                    ],
                    "is_threat": [
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false"
                    ],
                    "is_unrated": [
                        "false",
                        "true",
                        "false",
                        "false",
                        "true",
                        "false",
                        "false",
                        "false",
                        "true",
                        "false",
                        "false",
                        "true",
                        "false",
                        "false",
                        "false",
                        "false",
                        "true",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false"
                    ],
                    "md5": [
                        "9c62f78acd5977d3d7c16758d381dd37",
                        "d7bfd2d576ceb6167f5ce1ba97c7690c",
                        "165b8ae5b63c8b653ea1268e2b2b71ff",
                        "6ca5c9288ea6f1cb14f9f52464ece934",
                        "a4c107ae9d6f4d8d008c7c6e56381b94",
                        "941bd590f69f26dc57ed443285360462",
                        "4cb11934b3032cf3ec581cfd2e539a3f",
                        "26abad7590e4ed511b7c1ced295e7b2e",
                        "db415ec3abc8507d9f1c0291cc1a7233",
                        "976f4b692cd2d94d932d2620f4946ca8",
                        "caae3468fa2444802c95d15b19c01560",
                        "45efaec64b50164ebfcfddd6d1ff2356",
                        "e9f68673ba379a062eb06da53d27d7c8",
                        "2af6f6a09d2766d6c517480ad773c493",
                        "bd9ef22e9f81c3a5cf6196270eaf7041",
                        "f872fd46ed41bc50a0835d9b90706b09",
                        "f9a6d916e2d739c514fc52621958f997",
                        "4be9413b7f7403235937814ea6a45853",
                        "94f17b9e355cc4b2bdce5d465bc14269",
                        "627f87ee9275286f4d792cb6df567227",
                        "03d4acdbc1463ceaa2e60a1e9f951174",
                        "3db9ec4c582cbec6077056f90bed4f72",
                        "2438a103ec3457fbadb938c37809c596",
                        "a2a911388b13cadbe931e80aaf519bac",
                        "98f192b3fec5da29da42f2259f60468d",
                        "0fb4f4bdaa86e731bbdb50436c8da028",
                        "c5ad291a3e6881877b969901b381e18f",
                        "c71bc7aed430e912670f7b9aa703116c",
                        "6a6ec219df44c4f8fd085a906b9a0ea1",
                        "acd64eb08ff62a222c1c18775d27c960"
                    ],
                    "node_id": [
                        "214",
                        "215",
                        "216",
                        "217",
                        "218",
                        "219",
                        "220",
                        "221",
                        "222",
                        "223",
                        "224",
                        "225",
                        "226",
                        "227",
                        "228",
                        "229",
                        "230",
                        "231",
                        "232",
                        "233",
                        "234",
                        "235",
                        "236",
                        "237",
                        "238",
                        "239",
                        "240",
                        "241",
                        "242",
                        "243"
                    ],
                    "pcap_index": [
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0"
                    ],
                    "score": [
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "0"
                    ],
                    "score_ai": [
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "2",
                        "0"
                    ],
                    "severity": [
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info",
                        "info"
                    ],
                    "threat": [
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false"
                    ],
                    "time": [
                        "2026-06-25 14:08:11",
                        "2026-06-25 14:08:12",
                        "2026-06-25 14:08:12",
                        "2026-06-25 14:08:16",
                        "2026-06-25 14:08:16",
                        "2026-06-25 14:08:16",
                        "2026-06-25 14:08:16",
                        "2026-06-25 14:08:26",
                        "2026-06-25 14:08:26",
                        "2026-06-25 14:08:27",
                        "2026-06-25 14:08:35",
                        "2026-06-25 14:08:35",
                        "2026-06-25 14:09:06",
                        "2026-06-25 14:09:06",
                        "2026-06-25 14:09:06",
                        "2026-06-25 14:09:06",
                        "2026-06-25 14:09:06",
                        "2026-06-25 14:09:06",
                        "2026-06-25 14:09:10",
                        "2026-06-25 14:09:14",
                        "2026-06-25 14:09:15",
                        "2026-06-25 14:09:27"
                    ],
                    "unrated": [
                        "false",
                        "true",
                        "false",
                        "false",
                        "true",
                        "false",
                        "false",
                        "false",
                        "true",
                        "false",
                        "false",
                        "true",
                        "false",
                        "false",
                        "false",
                        "false",
                        "true",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false",
                        "false"
                    ],
                    "uri": [
                        "203.0.113.1:443",
                        "203.0.113.2:443",
                        "203.0.113.3:443",
                        "http://host1.example.net",
                        "203.0.113.4:443",
                        "http://host2.example.net",
                        "203.0.113.5:443",
                        "http://host3.example.net",
                        "203.0.113.6:443",
                        "203.0.113.7:443",
                        "http://host4.example.net",
                        "203.0.113.8:443",
                        "http://host5.example.net",
                        "203.0.113.9:80",
                        "Synthetic analysis text for the test fixture.",
                        "http://host6.example.net",
                        "203.0.113.10:80",
                        "http://host6.example.net/msdownload/update/v3/static/trustedr/en/pinrulesstl.cab?fe99a957f9f80c5d",
                        "203.0.113.11:80",
                        "203.0.113.12:80",
                        "203.0.113.13:80",
                        "http://host6.example.net/msdownload/update/v3/static/trustedr/en/pinrulesstl.cab?cf67844545f4d30f",
                        "https://host2.example.net",
                        "https://host4.example.net",
                        "https://host3.example.net",
                        "https://host6.example.net/msdownload/update/v3/static/trustedr/en/pinrulesstl.cab?fe99a957f9f80c5d",
                        "https://host7.example.net",
                        "https://host1.example.net",
                        "https://host6.example.net/msdownload/update/v3/static/trustedr/en/pinrulesstl.cab?cf67844545f4d30f",
                        "Synthetic analysis text for the test fixture."
                    ]
                },
                "rating_override": {
                    "analysis_status": "COMPLETED",
                    "applied": "false",
                    "type": "NONE"
                },
                "threat_summary": {
                    "top_mitre_tactics": {
                        "hits": [
                            "3",
                            "1",
                            "1",
                            "1"
                        ],
                        "name": [
                            "Abuse Elevation Control Mechanism",
                            "Indicator Removal on Host",
                            "Ingress Tool Transfer",
                            "Command and Scripting Interpreter"
                        ],
                        "severity": [
                            "medium",
                            "low",
                            "low",
                            "low"
                        ],
                        "tactic": [
                            "Privilege Escalation",
                            "Defense Evasion",
                            "Command and Control",
                            "Execution"
                        ],
                        "technique_id": [
                            "T1548",
                            "T1070",
                            "T1105",
                            "T1059"
                        ]
                    },
                    "unrated_net_nodes": {
                        "category": [
                            "Unrated",
                            "Unrated",
                            "Unrated",
                            "Unrated",
                            "Unrated"
                        ],
                        "is_threat": [
                            "false",
                            "false",
                            "false",
                            "false",
                            "false"
                        ],
                        "is_unrated": [
                            "true",
                            "true",
                            "true",
                            "true",
                            "true"
                        ],
                        "md5": [
                            "d7bfd2d576ceb6167f5ce1ba97c7690c",
                            "a4c107ae9d6f4d8d008c7c6e56381b94",
                            "db415ec3abc8507d9f1c0291cc1a7233",
                            "45efaec64b50164ebfcfddd6d1ff2356",
                            "f9a6d916e2d739c514fc52621958f997"
                        ],
                        "node_id": [
                            "215",
                            "218",
                            "222",
                            "225",
                            "230"
                        ],
                        "pcap_index": [
                            "0",
                            "0",
                            "0",
                            "0",
                            "0"
                        ],
                        "score": [
                            "0",
                            "0",
                            "0",
                            "0",
                            "0"
                        ],
                        "score_ai": [
                            "2",
                            "2",
                            "2",
                            "2",
                            "2"
                        ],
                        "severity": [
                            "info",
                            "info",
                            "info",
                            "info",
                            "info"
                        ],
                        "threat": [
                            "false",
                            "false",
                            "false",
                            "false",
                            "false"
                        ],
                        "time": [
                            "2026-06-25 14:08:12",
                            "2026-06-25 14:08:16",
                            "2026-06-25 14:08:26",
                            "2026-06-25 14:08:35",
                            "2026-06-25 14:09:06"
                        ],
                        "unrated": [
                            "true",
                            "true",
                            "true",
                            "true",
                            "true"
                        ],
                        "uri": [
                            "203.0.113.2:443",
                            "203.0.113.4:443",
                            "203.0.113.6:443",
                            "203.0.113.8:443",
                            "203.0.113.10:80"
                        ]
                    }
                },
                "verdict": {
                    "ai_score": "0",
                    "category": "CLEAN",
                    "is_malicious": "false",
                    "recommended_action": "MONITOR",
                    "score": "0",
                    "severity": "info"
                }
            },
            "rating": "Malicious",
            "result": {
                "created_at": "2026-06-25T14:13:55.526Z",
                "file_type": "msi",
                "id": "331",
                "malware_name": "PossibleThreat",
                "rating": "Malicious",
                "rating_source": "AV Scan Engine",
                "score": 1
            },
            "submission": {
                "created_at": "2026-06-25T14:05:00.732Z",
                "file_name": "sample-3.msi",
                "file_size": 26169344,
                "id": "166",
                "overall_rating": "Malicious",
                "sid": "5e1c757715ad77f26c7",
                "status": "2",
                "total_jobs": 1,
                "updated_at": "2026-11-27T10:00:00.000Z"
            },
            "verdict": {
                "ai_score": 0,
                "category": "CLEAN",
                "is_malicious": false,
                "recommended_action": "MONITOR",
                "score": 0,
                "severity": "info"
            }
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
| file.code_signature.exists | Boolean to capture if a signature is present. | boolean |
| file.extension | File extension, excluding the leading dot. Note that when the file name has multiple extensions (example.tar.gz), only the last one should be captured ("gz", not "tar.gz"). | keyword |
| file.hash.md5 | MD5 hash. | keyword |
| file.hash.sha1 | SHA1 hash. | keyword |
| file.hash.sha256 | SHA256 hash. | keyword |
| file.name | Name of the file including the extension, without the directory. | keyword |
| file.size | File size in bytes. Only relevant when `file.type` is "file". | long |
| input.type | Type of Filebeat input. | keyword |
| threat.tactic.name | Name of the type of tactic used by this threat. You can use a MITRE ATT&CK® tactic, for example. (ex. https://attack.mitre.org/tactics/TA0002/) | keyword |
| threat.technique.id | The id of technique used by this threat. You can use a MITRE ATT&CK® technique, for example. (ex. https://attack.mitre.org/techniques/T1059/) | keyword |
| threat.technique.name | The name of technique used by this threat. You can use a MITRE ATT&CK® technique, for example. (ex. https://attack.mitre.org/techniques/T1059/) | keyword |
| threat.technique.name.text | Multi-field of `threat.technique.name`. | match_only_text |
| threatmon.sandbox.behavior | The behaviour analysis (meta, verdict, rating override, file, indicators, MITRE techniques, network nodes, threat summary and AI summary), without the process, file and registry operation lists. | flattened |
| threatmon.sandbox.customer_name | MSSP accounts, the customer (sub company) of the submission. | keyword |
| threatmon.sandbox.rating | The rating of the analysed file (Clean, Suspicious, Malicious), else of the submission. | keyword |
| threatmon.sandbox.result.created_at | When the analysis finished. | date |
| threatmon.sandbox.result.file_type | The type of the analysed file. | keyword |
| threatmon.sandbox.result.id | The ID of the analysis result. | keyword |
| threatmon.sandbox.result.malware_name | The malware name, when one was found. | keyword |
| threatmon.sandbox.result.rating | The rating of the analysed file. | keyword |
| threatmon.sandbox.result.rating_source | The engine that gave the rating, for example `AV Scan Engine` or `Dynamic Scan (Cloud)`. | keyword |
| threatmon.sandbox.result.score | The score of the analysed file. | long |
| threatmon.sandbox.submission.created_at | When the file was submitted. | date |
| threatmon.sandbox.submission.file_name | The name of the submitted file. | keyword |
| threatmon.sandbox.submission.file_size | The size of the submitted file in bytes. | long |
| threatmon.sandbox.submission.id | The ID of the submission. | keyword |
| threatmon.sandbox.submission.overall_rating | The rating of the whole submission. | keyword |
| threatmon.sandbox.submission.sid | The sandbox ID of the submission, used for its results. | keyword |
| threatmon.sandbox.submission.status | The analysis status of the submission (2 is completed). | keyword |
| threatmon.sandbox.submission.total_jobs | The number of files analysed for the submission (an archive has several). | long |
| threatmon.sandbox.submission.updated_at | When the submission last changed. | date |
| threatmon.sandbox.verdict.ai_score | The AI verdict score. | long |
| threatmon.sandbox.verdict.category | The verdict category, for example `CLEAN` or `MALICIOUS`. | keyword |
| threatmon.sandbox.verdict.is_malicious | Whether the sandbox judged the file malicious. | boolean |
| threatmon.sandbox.verdict.recommended_action | The recommended action, for example `MONITOR` or `BLOCK`. | keyword |
| threatmon.sandbox.verdict.score | The verdict score. | long |
| threatmon.sandbox.verdict.severity | The verdict severity. | keyword |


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

This integration uses the ThreatMon External API:

- Alarms: `GET /v1/vulnerabilities/{page}` with `lastUpdateStartDate`, `afterAlarmCode`, and optionally `customerName` and `severities`.
- Risk posture: `GET /v1/ciso/dashboard`, `GET /v1/alarm/status`, `GET /v1/alarm/severity`, `GET /v1/alarm/total`.
- Vulnerability intelligence: `GET /v1/cve/subscriptions/vulnerabilities` (subscribed source) or `GET /v1/cve/vulnerabilities` with `dateField=updated` (all source).
- Digital Footprint: `GET /df/ip/{page}`, `/df/cloudIp/{page}`, `/df/domains/{page}`, `/df/subdomains/{page}`, `/df/cloudSubdomain/{page}`, `/df/whois/{page}`, `/df/website/{page}`, `/df/ssl/{page}`, `/df/technology/{page}`, `/df/v2/dnsRecord/{page}`, `/df/bucket/{page}`, `/df/bucketFile/{page}`.
- Sandbox: `GET /v1/sandbox/submissions` and `GET /v1/sandbox/submission/{sid}/results`.
