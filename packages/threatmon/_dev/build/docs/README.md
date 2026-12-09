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

{{event "alert"}}

#### Exported fields

{{fields "alert"}}

### risk

The `risk` data stream collects the ThreatMon risk score, module scores and alarm statistics.

#### Example

{{event "risk"}}

#### Exported fields

{{fields "risk"}}

### vulnerability

The `vulnerability` data stream collects CVEs from ThreatMon Vulnerability Knowledge.

#### Example

{{event "vulnerability"}}

#### Exported fields

{{fields "vulnerability"}}

### asset

The `asset` data stream collects the ThreatMon Digital Footprint inventory.

#### Example

{{event "asset"}}

#### Exported fields

{{fields "asset"}}

### sandbox

The `sandbox` data stream collects ThreatMon Sandbox analysis results.

#### Example

{{event "sandbox"}}

#### Exported fields

{{fields "sandbox"}}

### Inputs used

{{ inputDocs }}

### API usage

This integration uses the ThreatMon External API:

- Alarms: `GET /v1/vulnerabilities/{page}` with `lastUpdateStartDate`, `afterAlarmCode`, and optionally `customerName` and `severities`.
- Risk posture: `GET /v1/ciso/dashboard`, `GET /v1/alarm/status`, `GET /v1/alarm/severity`, `GET /v1/alarm/total`.
- Vulnerability intelligence: `GET /v1/cve/subscriptions/vulnerabilities` (subscribed source) or `GET /v1/cve/vulnerabilities` with `dateField=updated` (all source).
- Digital Footprint: `GET /df/ip/{page}`, `/df/cloudIp/{page}`, `/df/domains/{page}`, `/df/subdomains/{page}`, `/df/cloudSubdomain/{page}`, `/df/whois/{page}`, `/df/website/{page}`, `/df/ssl/{page}`, `/df/technology/{page}`, `/df/v2/dnsRecord/{page}`, `/df/bucket/{page}`, `/df/bucketFile/{page}`.
- Sandbox: `GET /v1/sandbox/submissions` and `GET /v1/sandbox/submission/{sid}/results`.
