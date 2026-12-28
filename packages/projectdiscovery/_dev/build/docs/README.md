{{- generatedHeader }}
# ProjectDiscovery Integration for Elastic

## Overview

The ProjectDiscovery integration for Elastic collects vulnerability findings and asset inventory from [ProjectDiscovery Cloud Platform](https://cloud.projectdiscovery.io) (PDCP). PDCP runs [Nuclei](https://github.com/projectdiscovery/nuclei) scans against your external attack surface and keeps an inventory of the assets it discovers.

### Compatibility

This integration supports the ProjectDiscovery Cloud Platform REST API (`https://api.projectdiscovery.io`, `v1` endpoints). It requires Kibana 9.4.4 or later.

### How it works

The integration uses the [CEL input](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-cel) to poll the PDCP API on a schedule.

- The `vulnerability` data stream pages through scan results that are sorted by `updated_at` and stores the newest timestamp it has seen as its cursor.
- The `asset` data stream pages through the asset enumeration contents in the same way.

Each data stream saves its cursor only after a full pass has finished. The asset stream also persists its current offset so an interrupted pass can resume. Events can be duplicated; asset deletions during an offset-based pass can shift an unseen asset before the next page, causing it to be missed until it is updated again.

Two transforms keep the latest state of each finding and each asset in lookup mode indices. The latest vulnerability index keeps findings of every status, so a finding that changes from `open` to `fixed` is updated in place. Filter on `projectdiscovery.vulnerability.vuln_status` to select current open findings. You can enrich findings with asset context by using an ES|QL `LOOKUP JOIN`.

## What data does this integration collect?

The ProjectDiscovery integration collects the following types of data:

* `vulnerability`: Nuclei findings from `GET /v1/scans/results`, including the template metadata, classification (CVE, CWE, CVSS, EPSS), the vulnerability status and the metadata of the affected asset.
* `asset`: Discovered assets from `GET /v1/asset/enumerate/contents`, including hosts, IPs, autonomous systems, ports, technologies, TLS certificates and cloud provider. Assets are ingested as entities (`event.kind: asset`, `entity.*`).

### Supported use cases

- Track exposed vulnerabilities in your external attack surface alongside your other security data.
- Find vulnerabilities in the Elastic Security Findings page by using the `security_solution-projectdiscovery.vulnerability_latest` index. The **Data source** field of the findings flyout links to the Nuclei template that detected the finding (`vulnerability.data_source.*`).
- Enrich findings with asset context (host, IP, technologies, TLS, cloud provider) by using ES|QL `LOOKUP JOIN`.
- Monitor remediation progress through the ProjectDiscovery vulnerability status (`open`, `fixed`, `false_positive`, and others) in `logs-projectdiscovery.vulnerability-*`. The latest vulnerability index keeps the latest status of every finding, so filter on `projectdiscovery.vulnerability.vuln_status: open` to list current open findings.
- Group findings and assets by root domain with `server.registered_domain`. For example, `codebox.example.co.uk` results in `example.co.uk`.
- Group findings and assets by network owner with `server.as.number` and `server.as.organization.name`.

### Dashboards

The integration includes two dashboards. Both are built with ES|QL and share dashboard controls that filter every panel, including the raw data panel:

- **[Logs ProjectDiscovery] Vulnerabilities**: Current open findings by severity, status, host, category, and protocol type; trends of findings seen, newly discovered, and fixed; CVE details with CVSS and EPSS scores; and the raw findings. Controls filter on severity, status, protocol type, and host. Panels that read the latest vulnerability index show open findings unless you select another status in the **Status** control.
- **[Logs ProjectDiscovery] Assets**: The asset inventory by source type, asset group, and registered domain; discovery trends; exposed services (ports, HTTP status codes, web servers, technologies, CDNs, and labels); TLS hygiene; the riskiest assets; and the raw assets. Controls filter on asset group, source type, registered domain, port, and technology.

![ProjectDiscovery vulnerabilities dashboard](../img/projectdiscovery-vulnerabilities.png)

![ProjectDiscovery assets dashboard](../img/projectdiscovery-assets.png)

Current-state panels and tables show retained findings or assets independently of the dashboard time range. Trend panels follow the selected time range and count distinct findings or assets per time bucket on `@timestamp`, which ProjectDiscovery updates on every rescan. A finding or asset therefore appears in each bucket in which it was seen, not only when it was first discovered.

### Vulnerability status

The pipeline maps the ProjectDiscovery status to the ECS `vulnerability.status` field. The original value stays unchanged in `projectdiscovery.vulnerability.vuln_status`. Matching ignores case and surrounding whitespace.

| `projectdiscovery.vulnerability.vuln_status` | `vulnerability.status` |
|---|---|
| `open` | `open` |
| `fix_in_progress` | `open` |
| `triaged` | `open` |
| `accepted_risk` | `open` |
| `fixed` | `fixed` |
| `false_positive` | `fixed` |
| `duplicate` | `unknown` |
| Any other value | `unknown` |
| Missing or empty | Not set |

The integration never produces `reopened`. The ProjectDiscovery API does not return that status, and the integration does not derive it from other fields such as `is_regression`.

The ECS `open` value is broader than the ProjectDiscovery `open` status, because it also covers `fix_in_progress`, `triaged` and `accepted_risk`. The dashboard and the ES|QL examples in this document therefore keep filtering on `projectdiscovery.vulnerability.vuln_status`.

### Root domain fields

Both data streams split the host name (`host.name`, or `url.domain` when the host name is missing or is not a domain name) into `server.domain`, `server.registered_domain`, `server.subdomain` and `server.top_level_domain`. The split uses the public suffix list, so multi-part suffixes such as `co.uk` are handled correctly. IP addresses and names without a public suffix do not populate these fields.

## What do I need to use this integration?

- A ProjectDiscovery Cloud Platform account with access to the team whose data you want to collect.
- A ProjectDiscovery API key and the Team ID.
- An Elastic deployment with Kibana 9.4.4 or later.

## How do I deploy this integration?

### Agent-based deployment

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html). You can install only one Elastic Agent per host.

Elastic Agent is required to poll the ProjectDiscovery API and ship the data to Elastic, where the events are processed by the integration's ingest pipelines.

### Elastic Managed deployment

Elastic Managed deployments are only supported in Elastic Serverless and Elastic Cloud environments. Elastic Managed deployments provide a means to ingest data while avoiding the orchestration, management, and maintenance needs associated with standard ingest infrastructure. Using an Elastic Managed deployment makes manual agent deployment unnecessary, allowing you to focus on your data instead of the agent that collects it.

For more information, refer to [Agentless integrations](https://www.elastic.co/guide/en/serverless/current/security-agentless-integrations.html) and [Agentless integrations FAQ](https://www.elastic.co/guide/en/serverless/current/agentless-integration-troubleshooting.html).

### Set up steps in ProjectDiscovery

1. Recommended: an Owner or Admin of the team invites a dedicated integration user with the **Viewer** role under **Settings → Team**. The Viewer role can read every endpoint this integration uses.
2. Sign in as that user and go to **Settings → API Key** (<https://cloud.projectdiscovery.io/settings/api-key>). Copy the API key.
3. In **Settings → Team** (<https://cloud.projectdiscovery.io/settings/team>), copy the **Team ID** of the team workspace.

API keys have no scopes. A key acts with the team role of the user who owns it.

#### Vendor resources

- [ProjectDiscovery API introduction](https://docs.projectdiscovery.io/api-reference/introduction)
- [Team administration and roles](https://docs.projectdiscovery.io/cloud/admin)

### Set up steps in Kibana

1. In Kibana, go to **Management → Integrations** and search for **ProjectDiscovery**.
2. Click **Add ProjectDiscovery**.
3. Configure the integration settings:
   - **API URL**: The ProjectDiscovery API base URL. The default is `https://api.projectdiscovery.io`.
   - **API Key**: The API key copied from ProjectDiscovery. It is sent in the `X-API-Key` header.
   - **Team ID**: The Team ID copied from ProjectDiscovery. It is sent in the `X-Team-Id` header and is normally required to collect team data.
   - **HTTP Client Timeout**, **Proxy URL** and **SSL Configuration**: Optional HTTP client settings.
4. Configure each data stream:
   - **Interval**: How often to poll the API. The defaults are `15m` for vulnerabilities and `1h` for assets.
   - **Initial Interval**: How far back to collect data on the first run, based on `updated_at`. The default is `720h` (30 days). If your tenant has not been scanned recently, increase this value. Otherwise, the first run collects nothing.
   - **Batch Size**: The number of records to request per page (maximum 100).
   - **Severity** (vulnerability only): The severities to collect. The default includes `info`. Remove `info` to reduce the volume.
5. Click **Save and continue**.

### Validation

1. In Kibana, go to **Discover** and select the `logs-*` data view.
2. Filter on `data_stream.dataset : "projectdiscovery.vulnerability"` or `data_stream.dataset : "projectdiscovery.asset"`.
3. Confirm that events appear. Events with `error.message` indicate API or decoding errors.
4. Go to **Stack Management → Transforms** and check that the `logs-projectdiscovery.latest_cdr_vulnerabilities-*` and `logs-projectdiscovery.latest_asset-*` transforms are started and healthy.
5. Go to **Dashboards** and open **[Logs ProjectDiscovery] Vulnerabilities** and **[Logs ProjectDiscovery] Assets**. Trend panels need data in more than one time bucket. Right after setup, select a shorter time range, such as the last 24 hours, if they show no results.

## Troubleshooting

- No data is collected on the first run: The default `720h` initial interval only covers findings and assets updated in the last 30 days. Increase **Initial Interval** if your last scan is older.
- Empty **Package** column in the Findings page: The integration sets `package.name` from the template metadata product or the CPE product. Most Nuclei findings (misconfiguration, TLS and header checks) have neither.
- A finding is missing from the latest index or the Findings page: The `latest_cdr_vulnerabilities` transform only reads documents from the last 90 days and removes findings that have no new document for 90 days (based on `@timestamp`). Check that the finding is present in `logs-projectdiscovery.vulnerability-*` and that its `projectdiscovery.vulnerability.vuln_status` is not what you filter out.
- Fixed or dismissed findings appear in the latest index or the Findings page: The latest index keeps the latest state of every finding, including `fixed`, `false_positive`, `duplicate` and `accepted_risk`. Filter on `projectdiscovery.vulnerability.vuln_status: open` to see only current open findings.
- The Findings flyout has an empty **Vulnerability Score** section: This section only displays CVSS vectors attributed to NVD, Red Hat or GHSA (`vulnerability.cvss.*`). Nuclei templates don't state the source of their CVSS data, so the integration doesn't populate these fields. The **CVSS** badge in the flyout header shows the template score from `vulnerability.score.base` and `vulnerability.score.version`.
- Assets disappear from the latest index: The `latest_asset` transform removes assets that have not been seen for 3 days (based on `entity.last_seen_timestamp`). 
- HTTP 401 or 403 errors: Check the API key, and check that its user is a member of the team in **Team ID**.
- HTTP 429 errors: ProjectDiscovery limits requests per minute. The integration throttles requests and retries with backoff. If errors persist, increase **Interval** or check whether other API clients share the same key.
- Missing team data: Check that **Team ID** is set to the team workspace that holds your scans and assets.

## Performance and scaling

- Every ProjectDiscovery rescan updates `updated_at` on every finding it detects again, so each scan cycle re-sends the whole active set of findings. With `info` severity, a large tenant can take several hours to collect a full cycle at the vulnerability API limit of 60 requests per minute. Removing `info` from **Severity** reduces this to minutes.
- The asset API is limited to 30 requests per minute. The integration requests at most one page every two seconds.
- Run only one integration policy per ProjectDiscovery team. Multiple policies share the same rate limit.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used

{{ inputDocs }}

### API usage

These APIs are used with this integration:

* [Get all results](https://docs.projectdiscovery.io/api-reference/results/get-all-results) (`GET /v1/scans/results`): Vulnerability findings.
* [Get all enumeration contents](https://docs.projectdiscovery.io/api-reference/enumerations/get-all-enumeration-contents) (`GET /v1/asset/enumerate/contents`): Asset inventory.

### Vendor documentation links

- [ProjectDiscovery Cloud Platform](https://docs.projectdiscovery.io/cloud/introduction)
- [Asset discovery overview](https://docs.projectdiscovery.io/cloud/assets/overview)
- [Nuclei](https://docs.projectdiscovery.io/opensource/nuclei/running)

### Latest indices and asset enrichment

The integration installs two transforms:

| Transform | Destination alias | Unique key | Retention |
|---|---|---|---|
| `latest_cdr_vulnerabilities` | `security_solution-projectdiscovery.vulnerability_latest` (alias of the `security_solution-projectdiscovery.vulnerability_latest-v3` index) | `event.id`, `data_stream.namespace` | 90 days on `@timestamp`. Findings of every status are kept. |
| `latest_asset` | `logs-projectdiscovery_latest.asset` | `event.dataset`, `entity.id`, `data_stream.namespace` | 3 days on `entity.last_seen_timestamp` |

Both destination indices use lookup mode, so you can join them in ES|QL. Findings reference their asset through `projectdiscovery.vulnerability.asset_metadata.id`, which matches `entity.id` in the asset index. Join on `data_stream.namespace` as well to match assets within the same namespace.

The latest asset transform sorts by `projectdiscovery.asset.updated_at` with microsecond precision. When `updated_at` is missing or empty, the pipeline uses `created_at` if it is valid, including for `entity.last_seen_timestamp`. Since retention uses that field, an asset whose fallback `created_at` is more than 3 days old can be removed from the latest index. If neither timestamp is available, or multiple snapshots share the same fallback timestamp, the latest transform cannot reliably order those snapshots.

`LOOKUP JOIN` replaces every column that also exists in the lookup index, including `@timestamp`, `event.*`, `host.*`, `server.*`, `url.*`, `tls.*` and `cloud.*`. When no asset matches, these columns become `null`. Copy the finding columns you need under new names and keep only those before the join:

```esql
FROM logs-projectdiscovery.vulnerability-*
| WHERE projectdiscovery.vulnerability.asset_metadata.id IS NOT NULL
| EVAL finding.timestamp = @timestamp, finding.id = event.id, entity.id = projectdiscovery.vulnerability.asset_metadata.id
| KEEP finding.timestamp, finding.id, entity.id, data_stream.namespace, vulnerability.id, vulnerability.severity, projectdiscovery.vulnerability.vuln_status
| LOOKUP JOIN logs-projectdiscovery_latest.asset ON entity.id, data_stream.namespace
| KEEP finding.timestamp, finding.id, vulnerability.id, vulnerability.severity, projectdiscovery.vulnerability.vuln_status, entity.id, entity.name, entity.type, host.ip
```

### Data streams

#### vulnerability

The `vulnerability` data stream provides Nuclei vulnerability findings from ProjectDiscovery Cloud Platform.

##### vulnerability fields

{{ fields "vulnerability" }}

##### vulnerability sample event

{{ event "vulnerability" }}

#### asset

The `asset` data stream provides the asset inventory discovered by ProjectDiscovery Cloud Platform, ingested as entities.

##### asset fields

{{ fields "asset" }}

##### asset sample event

{{ event "asset" }}

{{ ilm }}

{{ transform }}
