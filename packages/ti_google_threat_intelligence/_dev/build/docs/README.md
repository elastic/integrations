# Google Threat Intelligence

## Overview

[Google Threat Intelligence](https://gtidocs.virustotal.com/) is a security solution that helps organizations detect, analyze, and mitigate threats. It leverages Google's global telemetry, advanced analytics, and vast infrastructure to provide actionable insights. Key features include threat detection, malware and phishing analysis, and real-time threat alerts.

Google Threat Intelligence integration offers support for three APIs and a file-based feed:
1. **[Threat List API](https://gtidocs.virustotal.com/reference/get-hourly-threat-list)** to deliver hourly data chunks. The Threat Lists feature allows customers to consume **Indicators of Compromise (IOCs)** categorized by various threat types.
2. **[IOC Stream API](https://gtidocs.virustotal.com/reference/get-objects-from-the-ioc-stream)** to deliver various types of **Indicators of Compromise (IOCs)** originating from multiple sources. Depending on the source of the notification, different context-specific attributes are added to the IOCs.
3. **[Vulnerability API](https://gtidocs.virustotal.com/reference/list-vulnerabilities)** to deliver **Vulnerability** objects enriched with GTI's assessment data, such as CVSS scores, EPSS, exploitation status, and CISA Known Exploited Vulnerabilities (KEV) information. Requires an **Enterprise Plus** subscription.
4. **[File Feed](https://gtidocs.virustotal.com/reference/file-feeds)** to deliver full file reports as downloadable packages, ingested from files on disk via the filestream input rather than a polling API. Requires a GTI subscription with file feed access. See the [File Feed](#file-feed) section for sourcing and setup.

## Threat List API Feeds

The Threat List API provides the following types of threat feeds:

- **Cryptominers**
- **Daily Top Trending**
- **First Stage Delivery Vectors**
- **Infostealers**
- **Internet of Things (IoT)**
- **Linux**
- **Malicious Network Infrastructure**
- **Malware**
- **Mobile**
- **OS X**
- **Phishing**
- **Ransomware**
- **Threat Actor**
- **Vulnerability Weaponization**

## GTI Subscription Tiers

Customers can access a subset of the available threat lists based on their **Google Threat Intelligence (GTI) tier**:

- **GTI Standard**: Ransomware, Malicious Network Infrastructure
- **GTI Enterprise**: Ransomware, Malicious Network Infrastructure, Malware, Threat Actor, Daily Top Trending
- **GTI Enterprise+**: Access to all available threat lists

**Note:** The **Vulnerability** data stream is a separate API from the Threat List API above and requires an **Enterprise Plus** subscription.

**Note:** The **File Feed** data stream is a separate, file-based source (not part of the Threat List API) and requires a GTI subscription with file feed access. See the [File Feed](#file-feed) section.

## Data Streams

Data collection is available for all threat feeds and IOC Stream, each with a separate data stream. By default, **Ransomware**  and **Malicious Network Infrastructure** is enabled. Users can enable additional data streams based on their GTI subscription tier. If a user enables data collection for a data stream they do not have access to, it will result in an error log on the **Discover** page.

## Requirements

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation
Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md).

## Setup

### To collect logs through REST API, follow the below steps:

- VirusTotal URL will work as the base URL for this integration: https://www.virustotal.com
- An API key will be used to authenticate your request.
- **Time Selection of Initial Interval and Interval**:
  - Users need to specify the **initial interval** and **interval** in an hourly format, such as **2h**, **3h**, etc.
**Note:** Threat-list packages are published hourly with a configurable availability delay (default `2h`). Set `initial_interval` and `interval` using hour units (for example `2h`, `3h`). The collector clamps requests to the latest available package hour.

### Enabling the integration in Elastic:

1. In Kibana, go to **Management > Integrations**.
2. In the "Search for integrations" search bar, type **Google Threat Intelligence**.
3. Click on the **Google Threat Intelligence** integration from the search results.
4. Click on the **Add Google Threat Intelligence** button to add the integration.
5. While adding the integration, to collect logs via REST API, provide the following details:
   - Enable the type of data stream you have access to.
   - Access Token
   - Initial Interval
   - Interval
   - (Optional) Query to add custom query filtering on relationship, GTI score, and positives. (not applicable to IOC Stream)
   - (Optional, Vulnerability only) Filter to add custom query filtering on the collected vulnerabilities. By default, this is set to `origin:"Google Threat Intelligence" cvss_3x_base_score:5+`, which limits collection to vulnerabilities curated by Google Threat Intelligence with a CVSS v3 base score of at least 5. Clear this setting to collect all vulnerabilities instead.
6. Click on **Save and Continue** to save the integration.
**Note:** Please make only the threat feed types you have the privilege to access are enabled.

### To collect logs from files (filestream), follow the following steps:

Air-gapped and other offline deployments have no route to the Google Threat Intelligence API. For these, each threat list data stream also offers a **filestream** input that reads threat list files already saved to disk, alongside the REST API input above. Documents are written to the same data streams and mappings, so the packaged dashboards and threat enrichment work the same way regardless of how the data arrived.

**File format.** The filestream input expects **NDJSON**: one IOC object per line, each line a single JSON object with a `data` field. This is not the pretty-printed JSON object with an `iocs` array that the API returns. The files must be plain `.ndjson`. The filestream input cannot read `.zip` or `.tar.gz` archives, and gzip-compressed files (`.gz`) are excluded.

**Producing the files.** Google Threat Intelligence does not write NDJSON files itself, so a collector with API access must create them. Call `GET /api/v3/threat_lists/{threat_list_id}/{hour}` (with the `x-apikey` header) on a host that can reach the API, take each element of the `iocs` array in the response, and write it as one `{"data":{...}}` JSON object per line to a `.ndjson` file named after the list and hour, for example `threat_list_ransomware-2025010112.ndjson`. Then copy the files to the air-gapped host and point the filestream input at them.

**Enabling file collection in Elastic:**

1. In Kibana, go to **Management → Integrations** and open the **Google Threat Intelligence** integration.
2. Enable the **Collect Google Threat Intelligence events via file** input for each threat list data stream you want to collect from files.
3. Set **Paths** to a glob that matches the NDJSON files for that data stream, for example `/path/to/threat_lists/*ransomware*.ndjson`. Paths have no default, so a path is required to enable the input.
4. Click **Save and Continue**.

Each line of an NDJSON file is ingested as its own indicator event.

## Transforming Data for Up-to-Date Insights

To keep the collected data up to date, **Transforms** are used.

Users can view the transforms by navigating to **Management > Stack Management > Transforms**.

Here, users can see continuously running transforms and also view the latest transformed GTI data in the **Discover** section.

Currently, 12 transforms are available across all GTI integration data streams.

The following list contains the transforms and their associated pipelines:

| Transform Name                                                                                                                                                                      | Description                                                                     |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| IP Transform (ID: `logs-ti_google_threat_intelligence.ip_ioc`, Pipeline: `ti_google_threat_intelligence-latest_ip_ioc-transform-pipeline`)                                          | Keeps IP entity type data up to date.                                           |
| URL Transform (ID: `logs-ti_google_threat_intelligence.url_ioc`, Pipeline: `ti_google_threat_intelligence-latest_url_ioc-transform-pipeline`)                                       | Keeps URL entity type data up to date.                                          |
| Domain Transform (ID: `logs-ti_google_threat_intelligence.domain_ioc`, Pipeline: `ti_google_threat_intelligence-latest_domain_ioc-transform-pipeline`)                              | Keeps Domain entity type data up to date.                                       |
| File Transform (ID: `logs-ti_google_threat_intelligence.file_ioc`, Pipeline: `ti_google_threat_intelligence-latest_file_ioc-transform-pipeline`)                                    | Keeps File entity type data up to date.                                         |
| IP IOC Stream Transform  (ID: `logs-ti_google_threat_intelligence.ip_ioc_st`, Pipeline: `ti_google_threat_intelligence-latest_ip_ioc_st-transform-pipeline`)                        | Keeps IP entity type data up to date for IOC Stream.                            |
| URL IOC Stream Transform  (ID: `logs-ti_google_threat_intelligence.url_ioc_st`, Pipeline: `ti_google_threat_intelligence-latest_url_ioc_st-transform-pipeline`)                     | Keeps URL entity type data up to date for IOC Stream.                           |
| Domain IOC Stream Transform  (ID: `logs-ti_google_threat_intelligence.domain_ioc_st`, Pipeline: `ti_google_threat_intelligence-latest_domain_ioc_st-transform-pipeline`)            | Keeps Domain entity type data up to date for IOC Stream.                        |
| File IOC Stream Transform  (ID: `logs-ti_google_threat_intelligence.file_ioc_st`, Pipeline: `ti_google_threat_intelligence-latest_file_ioc_st-transform-pipeline`)                  | Keeps File entity type data up to date for IOC Stream.                          |
| Vulnerability Transform (ID: `logs-ti_google_threat_intelligence.vulnerability`)                                                                                                    | Keeps Vulnerability data up to date.                                            |
| Detected IOC Transform (ID: `logs-ti_google_threat_intelligence.rule`, Pipeline: `ti_google_threat_intelligence-correlation_detection_rule-pipeline`)                               | Filters and extracts necessary information from Detected IOCs from threat feed. |
| Detected IOC from IOC stream Transform (ID: `logs-ti_google_threat_intelligence.rule_ioc_st`, Pipeline: `ti_google_threat_intelligence-correlation_detection_rule_ioc_st-pipeline`) | Filters and extracts necessary information from Detected IOCs from IOC stream.  |
| Detected Vulnerability Transform (ID: `logs-ti_google_threat_intelligence.rule_vuln`, Pipeline: `ti_google_threat_intelligence-correlation_detection_rule_vulnerability-pipeline`)  | Filters and extracts necessary information from Detected Vulnerabilities.       |

All the GTI transforms are automatically started and the dashboards `Threat Feed Overview`, `IOC Stream Overview`, and `Vulnerability Overview` are populated.

The `labels.is_transform_source` field indicates log origin:
- **False** for transformed index
- **True** for source index

> **Deprecated:** `labels.is_transform_source` is deprecated in favor of `labels.is_ioc_transform_source` (`"true"` on the raw source data streams, `"false"` on the transformed destination indices). New queries, dashboards, and detection rules should use `labels.is_ioc_transform_source`; this is the field Elastic's built-in Threat Intel Indicator Match rules rely on to exclude raw source documents. `labels.is_transform_source` continues to work and will be removed in a future major version. On upgrade the `"true"` label is added in place to the current write index of each source data stream, so every document already in that index (old and new) is labeled at once; older source backing indices are not relabeled and keep matching the built-in rules until their documents age out of the rules' 30-day window. The transform destination `_latest` indices only receive `labels.is_ioc_transform_source: "false"` on a fresh install or when the transforms are next rebuilt, so on an upgraded install select the latest transformed data by scoping queries to the relevant moving destination alias, such as `_index: logs-ti_google_threat_intelligence_latest.file_ioc` for file indicators, rather than relying on `labels.is_ioc_transform_source: "false"`.

For example:

- The query `event.module: ti_google_threat_intelligence and labels.is_ioc_transform_source: "true"` indicates that the logs originate from the **source index**.
- The query `_index: logs-ti_google_threat_intelligence_latest.file_ioc` returns the latest transformed **File IOC** data. Use the corresponding moving destination alias for other latest transform data, such as `logs-ti_google_threat_intelligence_latest.ip_ioc`, `logs-ti_google_threat_intelligence_latest.url_ioc`, `logs-ti_google_threat_intelligence_latest.domain_ioc`, `logs-ti_google_threat_intelligence_latest.vulnerability`, or the `_ioc_st` aliases.

A **retention policy** is used to remove data older than the default retention period. For more details, refer to the [Retention Policy Documentation](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-transform-put-transform#operation-transform-put-transform-body-application-json-retention_policy).

In this integration, the transform destination indices have a **retention period of 30 days**. This does not apply to the File Feed source data stream (`logs-ti_google_threat_intelligence.file_feed-*`), which is kept for about **7 days** - see the [File Feed](#file-feed) section for how to extend it.

### Customizing Detection Rules

Detection Rules match the user's data with GTI data, generating an alert if a match is found. To access detection rules:

1. Navigate to **Security > Rules > Detection Rules** and click on **Add Elastic Rules**.
2. Search for **Google Threat Intelligence** to find prebuilt Elastic detection rules.
3. Detection rules are available for **IP, URL, File, and Domain**, each with a Threat List and an IOC Stream variant. A separate detection rule is also available for **Vulnerability**. Users can install one or more rules as needed.

To customize a rule for your Elastic environment:

1. Click the three dots on the right side of any detection rule.
2. Select **Duplicate Rule**.
3. Modify the duplicated rule to tailor it to your Elastic environment:
   - **Index Pattern**: Add the index pattern relevant to your data. Keeping this specific ensures optimal performance.
   - **Custom Query**: Further refine rule conditions.
   - **Indicator Mapping**: Map relevant fields from your Elastic environment to GTI fields. Do not modify the **indicator index field**.
   - **Schedule Rules**:
     - **Set Runs Every** - Defines how frequently the rule runs.
     - **Additional Lookback Time** - Specifies how far back to check for matches.

Once saved, successfully executed rules will generate alerts. Users can view these alerts in the **Alerts** section.

The following are the names of the nine sample rules:

| Sample Rule Name                                             | Description                                                                                                                           |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| Google Threat Intelligence URL IOC Correlation               | Detects and alerts on matches between URL IOCs collected by GTI data with user's selected Elastic environment data.                   |
| Google Threat Intelligence Domain IOC Correlation            | Detects and alerts on matches between Domain IOCs collected by GTI data with user's selected Elastic environment data.                |
| Google Threat Intelligence File IOC Correlation              | Detects and alerts on matches between File IOCs collected by GTI data with user's selected Elastic environment data.                  |
| Google Threat Intelligence IP Address IOC Correlation        | Detects and alerts on matches between IP Address IOCs collected by GTI data with user's selected Elastic environment data.            |
| Google Threat Intelligence URL IOC Stream Correlation        | Detects and alerts on matches between URL IOCs collected by GTI IOC Stream data with user's selected Elastic environment data.        |
| Google Threat Intelligence Domain IOC Stream Correlation     | Detects and alerts on matches between Domain IOCs collected by GTI IOC Stream data with user's selected Elastic environment data.     |
| Google Threat Intelligence File IOC Stream Correlation       | Detects and alerts on matches between File IOCs collected by GTI IOC Stream data with user's selected Elastic environment data.       |
| Google Threat Intelligence IP Address IOC Stream Correlation | Detects and alerts on matches between IP Address IOCs collected by GTI IOC Stream data with user's selected Elastic environment data. |
| Google Threat Intelligence Vulnerability Correlation         | Detects and alerts on matches between Vulnerabilities collected by GTI data with user's selected Elastic environment data.            |

#### Overlap with Elastic's built-in Threat Intel Indicator Match rules

In addition to the GTI detection rules described above, Elastic ships built-in **Threat Intel Indicator Match** rules (Hash, IP Address, URL, Email, and Windows Registry) that match against every `logs-ti_*` index, including the indices written by this package. Both rule sets can match against the same GTI latest destination indices: the GTI rules use `logs-ti_google_threat_intelligence_latest.dest_*` indices directly, and the built-in Threat Intel rules include those indices through their `logs-ti_*` threat index pattern. If you enable both, you may see duplicate alerts for file hash, IP address, and URL matches, and the two rule sets are not interchangeable.

|  | GTI rules | Elastic built-in Threat Intel rules |
| --- | --- | --- |
| Installed from | Add Elastic Rules → Google Threat Intelligence | Add Elastic Rules → Threat Intel |
| Indicator source | GTI only (`logs-ti_google_threat_intelligence_latest.dest_*`) | All installed Threat Intelligence integrations (`logs-ti_*`, `filebeat-*`) |
| Indicator types | File, IP, URL, Domain (Threat List and IOC Stream), Vulnerability | File hash, IP, URL, Email, Windows Registry |
| Hash event fields matched | `file.hash.sha256`, `email.attachments.file.hash.sha256` | md5, sha1, and sha256 on `file`, `process`, and `dll` |
| URL fields | `url.original` | Uses `url.full` in the event query and also maps `url.original` |
| GTI enrichment fields on alerts (`gti.threat.indicator.*`: verdict, severity, threat score, attributes; `gti.vulnerability`) | Yes | No (ECS `threat.indicator.*` fields only) |
| Feeds GTI enrichment dashboards (`Threat Intelligence`, `Adversary Intelligence`, `IOC Stream Threat Intelligence`, `Vulnerability Intelligence`) | Yes | No |

**Which to use:**

- Use the **GTI detection rules** if you want alerts to populate GTI's enrichment dashboards, need Domain or Vulnerability matching, or want GTI-specific fields attached to alerts. The GTI alert transforms read alerts tagged `Google Threat Intelligence` and populate the `Threat Intelligence`, `Adversary Intelligence`, `IOC Stream Threat Intelligence`, and `Vulnerability Intelligence` dashboards. Alerts from the built-in Threat Intel rules do not have this tag, so the GTI alert transforms do not copy them into the enriched GTI data streams.
- Use the **built-in Indicator Match rules** if you want a single rule set that covers all of your installed Threat Intelligence integrations, not just GTI, or need the broader hash coverage for `process` and `dll` fields.
- If you enable both, expect duplicate alerts for File, IP, and URL matches against GTI indicators. To avoid this, turn off the overlapping built-in rules, add a rule exception, or duplicate the built-in rule and add `and not event.module: ti_google_threat_intelligence` to its threat query so it excludes GTI indicators.

The built-in Threat Intel rules exclude documents with `labels.is_ioc_transform_source: "true"`. This package sets that label on its raw source data streams alongside the deprecated `labels.is_transform_source` field so the built-in rules only match the GTI latest transform destination indices. Older source backing indices (all but each source data stream's write index at upgrade time) are not relabeled and can keep matching the built-in rules until their documents age out of the rules' 30-day window.

**Note:** The following three transforms are available to filter relevant data from alerts.

- Detected IOC Transform (ID: `logs-ti_google_threat_intelligence.rule`)
- Detected IOC from IOC stream Transform (ID: `logs-ti_google_threat_intelligence.rule_ioc_st`)
- Detected Vulnerability Transform (ID: `logs-ti_google_threat_intelligence.rule_vuln`)

These transforms are automatically started to populate `Threat Intelligence`, `Adversary Intelligence`, `IOC Stream Threat Intelligence`, and `Vulnerability Intelligence` dashboards. The `data_stream.dataset: ti_google_threat_intelligence.enriched_ioc`, `data_stream.dataset: ti_google_threat_intelligence.enriched_ioc_stream`, and `data_stream.dataset: ti_google_threat_intelligence.enriched_vulnerability` fields represent logs for current threat intelligence data, which can be analyzed in the **Discover** section.

## Limitations

1. If an event contains multiple matching mappings (e.g., two file hash fields within the same event match GTI data), only one alert per detection rule will be generated for that event.
2. If GTI information is ingested and processed by a transform, and the GTI source information is updated later, the changes are not reflected in the dashboards because the Elastic detection rules only run on the transformed (destination) data.
3. Enabling both the GTI detection rules and Elastic's built-in Threat Intel Indicator Match rules can result in duplicate alerts for file hash, IP address, and URL matches. See [Overlap with Elastic's built-in Threat Intel Indicator Match rules](#overlap-with-elastics-built-in-threat-intel-indicator-match-rules) above for guidance on choosing rules and avoiding duplicate alerts.


## Troubleshooting

1. If you see an error like `Package 2025031310 is not available until 2025-03-13 at 11:00 UTC because of privacy policy.`, ensure that your initial interval and interval are set in hours and the initial interval is greater than two hours.
2. If events are not appearing in the transformed index, check if transforms are running without errors. If you encounter issues, refer to [Troubleshooting transforms](https://www.elastic.co/guide/en/elasticsearch/reference/current/transform-troubleshooting.html).
3. If detection rules take longer to run, ensure you have specified index patterns and applied queries to make your source events more specific.
   **Note:** More events in index patterns mean more time needed for detection rules to run.
5. Ensure that relevant fields are correctly mapped in the **Indicator Mapping** section. Verify that fields in the specified index pattern are properly mapped, and ensure entity-specific fields (e.g., IP fields to IP fields, keyword fields like file hash SHA256 to corresponding file hash SHA256 fields) are accurately configured.
6. If any transform is not in a **Healthy** state, try resetting it:
   - Click the **three dots** next to the transform, then select **Reset**.
   - After resetting, restart the transform if they are not automatically started.

## Logs Reference

### Cryptominers

This is the `Cryptominer` dataset.

#### Example

{{event "cryptominer"}}

{{fields "cryptominer"}}

### File Feed

This is the `File Feed` dataset. It collects Google Threat Intelligence File Feed records from files on disk using the filestream input. The File Feed is distributed as bzip2-compressed NDJSON. Decompress each package to NDJSON on disk before pointing the input at it. Each line is one File Feed object exactly as delivered by Google - a bare JSON object parsed into `gti.file_feed`, with no `{"data": {...}}` wrapper (unlike the threat-list files described above).

**Producing the files.** File Feed packages are published by the Google Threat Intelligence [file feed API](https://gtidocs.virustotal.com/reference/file-feeds) and require a GTI subscription with file feed access. Per-minute batches are served by `GET /api/v3/feeds/files/{YYYYMMDDhhmm}` (authenticated with an `x-apikey` header); each batch is a single bzip2-compressed NDJSON file, one File Feed object per line. Hourly batches are served by `GET /api/v3/feeds/files/hourly/{YYYYMMDDhh}` and return a `.tar.bz2` archive of the 60 per-minute files, which must be untarred before each member is decompressed. On a host with API access, download each batch and decompress it (untar hourly archives first) to `.ndjson` files on disk, then copy the files to the host running Elastic Agent and point **Paths** at them, for example `/path/to/file_feed/*.ndjson`.

A record is promoted to `threat.indicator.*` when any of the following is true:

- its GTI verdict is in the **Indicator verdicts** list (default `VERDICT_MALICIOUS`), or
- it is `VERDICT_SUSPICIOUS` and its threat score is greater than or equal to the **Minimum threat score for suspicious promotion** (default `70`), or
- its `last_analysis_stats.malicious` count is greater than or equal to the **Minimum malicious detections** value (default `5`), regardless of verdict.

By default, **Drop records below the indicator threshold** (`drop_below_threshold`) is enabled, so records that are not promoted are discarded and never stored. Disable it to retain every record under `gti.file_feed.*`. Only promoted records carry `threat.indicator.*` and feed the File IOC transform.

File Feed source data is short-lived regardless of this setting: the packaged ILM policy `logs-ti_google_threat_intelligence.file_feed-default_policy` rolls over daily and deletes after about **7 days** on stateful deployments, and `lifecycle.yml` sets `data_retention: 7d` on Serverless. Disabling the drop therefore keeps non-indicator records for roughly a week, not indefinitely. To build a longer local reputation/hunting corpus, extend retention on both mechanisms: on stateful deployments, create your own ILM policy and set it as `index.lifecycle.name` in the `logs-ti_google_threat_intelligence.file_feed@custom` component template (see [Customize data retention policies for integrations](https://www.elastic.co/docs/reference/fleet/data-streams-ilm-tutorial)) - do not edit the packaged `logs-ti_google_threat_intelligence.file_feed-default_policy`, because Fleet reinstalls it on upgrade. On Serverless, use `PUT _data_stream/logs-ti_google_threat_intelligence.file_feed-<namespace>/_lifecycle`.

#### Example

{{event "file_feed"}}

{{fields "file_feed"}}

### First Stage Delivery Vectors

This is the `First Stage Delivery Vectors` dataset.

#### Example

{{event "first_stage_delivery_vectors"}}

{{fields "first_stage_delivery_vectors"}}

### Infostealers

This is the `Infostealers` dataset.

#### Example

{{event "infostealer"}}

{{fields "infostealer"}}

### IOC Stream

This is the `IOC Stream` dataset.

#### Example

{{event "ioc_stream"}}

{{fields "ioc_stream"}}

### Internet of Things

This is the `Internet of Things` dataset.

#### Example

{{event "iot"}}

{{fields "iot"}}

### Linux

This is the `Linux` dataset.

#### Example

{{event "linux"}}

{{fields "linux"}}

### Malicious Network Infrastructure

This is the `Malicious Network Infrastructure` dataset.

#### Example

{{event "malicious_network_infrastructure"}}

{{fields "malicious_network_infrastructure"}}

### Malware

This is the `Malware` dataset.

#### Example

{{event "malware"}}

{{fields "malware"}}

### Mobile

This is the `Mobile` dataset.

#### Example

{{event "mobile"}}

{{fields "mobile"}}

### OS X

This is the `OS X` dataset.

#### Example

{{event "osx"}}

{{fields "osx"}}

### Phishing

This is the `Phishing` dataset.

#### Example

{{event "phishing"}}

{{fields "phishing"}}

### Ransomware

This is the `Ransomware` dataset.

#### Example

{{event "ransomware"}}

{{fields "ransomware"}}

### Threat Actor

This is the `Threat Actor` dataset.

#### Example

{{event "threat_actor"}}

{{fields "threat_actor"}}

### Daily Top trending

This is the `Daily Top trending` dataset.

#### Example

{{event "trending"}}

{{fields "trending"}}

### Vulnerability

This is the `Vulnerability` dataset.

#### Example

{{event "vulnerability"}}

{{fields "vulnerability"}}

### Vulnerability Weaponization

This is the `Vulnerability Weaponization` dataset.

#### Example

{{event "vulnerability_weaponization"}}

{{fields "vulnerability_weaponization"}}
