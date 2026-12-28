# GitHub Integration

The GitHub integration collects events from the [GitHub API](https://docs.github.com/en/rest) and Azure Eventhub. It can also retrieve global advisories (reviewed or unreviewed) from the GitHub Security Advisories database, and collect an inventory of organization members and teams for entity analytics, and the dependency inventory (SBOM) of repositories.

## Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it. This functionality is in beta and is subject to change. Beta features are not subject to the support SLA of official GA features.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

## What do I need to use this integration?

To use this integration, the following prerequisites must be met:

For GitHub Enterprise Cloud:
  - You must be an enterprise owner.
  - Your enterprise account must be on a GitHub Enterprise Cloud plan that includes audit log access.

For GitHub Enterprise Server:
  - You need to be a site administrator to access the audit log for the entire instance.
  - The audit log is part of the server deployment. Ensure audit logging is enabled in the server configuration.

For Organizations:
  - You must be an organization owner.
  - You must be using GitHub Enterprise Cloud.
  - The organization must be part of an enterprise plan that includes audit log functionality.

The prerequisites of the Dependencies data stream are different. See [Requirements](#requirements) in the Dependencies section.

## Logs

### Audit

The GitHub audit log records all events related to the GitHub organization/enterprise. See [Organization audit log actions](https://docs.github.com/en/organizations/keeping-your-organization-secure/reviewing-the-audit-log-for-your-organization#audit-log-actions) and [Enterprise audit log actions](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/about-the-audit-log-for-your-enterprise) for more details.

The GitHub integration can collect audit logs from the following sources: [GitHub API](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/using-the-audit-log-api-for-your-enterprise), [Azure Event Hubs](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-azure-event-hubs), [Azure Blob Storage](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-azure-blob-storage), [AWS S3 or AWS SQS](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-amazon-s3) and [Google Cloud Storage](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-google-cloud-storage).

When using GitHub API to collect audit log events, below requirements must be met for Personal Access Token (PAT):
 - You must use a Personal Access Token with `read:audit_log` scope. This applies to both organization and enterprise admins.
 - If you're an enterprise admin, ensure your token also includes `admin:enterprise` scope to access enterprise-wide logs.

To collect audit log events from Azure Event Hubs, follow the [guide](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-azure-event-hubs) to setup audit log streaming.

**Authentication (Azure Event Hub):** The Event Hub input supports two authentication methods: **connection string** (default) and **client secret** (Microsoft Entra ID). For setup steps, required RBAC roles (Azure Event Hubs Data Receiver, Storage Blob Data Contributor), and configuration options, see the [Azure Logs integration](https://docs.elastic.co/integrations/azure) or [Filebeat azure-eventhub input](https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-input-azure-eventhub.html) documentation.

To collect audit log events from Azure Blob Storage, follow the [guide](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-azure-blob-storage) to setup audit log streaming.
To collect audit log events from AWS S3 or AWS SQS, follow the [guide](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-amazon-s3) to setup audit log streaming. For more details, refer to this [documentation](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise).
To collect audit log events from Google Cloud Storage, follow the [guide](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-google-cloud-storage) to setup audit log streaming.

For Filebeat input documentation, refer to the following pages:
 - [Azure Event Hub](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-azure-eventhub)
 - [Azure Blob Storage](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-azure-blob-storage)
 - [AWS S3](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-aws-s3)
 - [Google Cloud Storage](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-gcs)

*This integration is not compatible with GitHub Enterprise server.*

#### Routing API request events to a separate data stream

When GitHub audit log streaming has [API Request Events](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise) enabled, `api.request` events are typically much higher in volume than regular audit records. To manage their retention and index lifecycle independently, enable the **Route API request events to a separate data stream** setting on the audit data stream. When enabled, events with `event.action` set to `api.request` are routed to the `github.api_requests` data stream (`logs-github.api_requests-*`) instead of `github.audit`.

Notes:
 - The setting is available on the streaming inputs only (AWS S3/SQS, Azure Blob Storage, Azure Event Hub and Google Cloud Storage). GitHub does not return `api.request` events through the REST audit log API, so the setting does not apply to the API input.
 - Enabling the setting only affects new data; existing documents remain in `logs-github.audit-*`. Queries that must span old and new data should target both data streams.
 - The rerouted documents keep the `github.*` field names, and carry a `route_api_request_events` tag.
 - Routing on its own does not change retention. To apply a different retention, customize the `logs-github.api_requests@custom` component template (for example, set `index.lifecycle.name` to an ILM policy, or set a data stream lifecycle `data_retention`).

{{fields "audit"}}

{{event "audit"}}

### API Request

The API Request data stream receives GitHub `api.request` audit log events rerouted from the audit data stream when the **Route API request events to a separate data stream** setting is enabled on a streaming audit input. It has no inputs of its own.

{{fields "api_requests"}}


### Code Scanning

The Code Scanning lets you retrieve all security vulnerabilities and coding errors from a repository setup using GitHub Advanced Security Code Scanning feature. Refer to [About code scanning](https://docs.github.com/en/code-security/code-scanning/automatically-scanning-your-code-for-vulnerabilities-and-errors/about-code-scanning) for more details.

To use this integration, GitHub Apps must have the `security_events` read permission. 
Or use a personal access token with the `security_events` scope for private repos or `public_repo` scope for public repos. Refer to [List code scanning alerts](https://docs.github.com/en/enterprise-cloud@latest/rest/code-scanning#list-code-scanning-alerts-for-a-repository).

{{fields "code_scanning"}}

{{event "code_scanning"}}


### Secret Scanning

The GitHub Secret Scanning lets you retrieve secret scanning for advanced security alerts from a repository setup using GitHub Advanced Security Secret Scanning feature. Refer to [About Secret scanning](https://docs.github.com/en/enterprise-cloud@latest/code-security/secret-scanning/about-secret-scanning) for more details.

To use this integration, GitHub Apps must have the `secret_scanning_alerts` read permission. 
Or you must be an administrator for the repository or for the organization that owns the repository, and you must use a personal access token with the `repo` scope or `security_events` scope. For public repositories, you may instead use the `public_repo` scope. Refer to [List secret scanning alerts](https://docs.github.com/en/enterprise-cloud@latest/rest/secret-scanning#list-secret-scanning-alerts-for-a-repository)

{{fields "secret_scanning"}}

{{event "secret_scanning"}}

### Dependabot

The GitHub Dependabot lets you retrieve known vulnerabilites in dependencies from a repository setup using GitHub Advanced Security Dependabot feature. Check [About Dependabot](https://docs.github.com/en/code-security/dependabot/dependabot-alerts) for more details.

To use this integration, you must be an administrator for the repository or for the organization that owns the repository, and you must use a personal access token with the `repo` scope or `security_events` scope. For public repositories, you may instead use the `public_repo` scope. Check [Authenticating with GraphQL](https://docs.github.com/en/graphql/guides/forming-calls-with-graphql#authenticating-with-graphql) and [Token Issue](https://github.com/dependabot/feedback/issues/169)

{{fields "dependabot"}}

{{event "dependabot"}}

### Issues

The GitHub Issues datastream lets you retrieve github issues, including pull requests, issue assignees, comments, labels, and milestones. Check [About Issues](https://docs.github.com/en/rest/issues/issues?apiVersion=latest) for more details. You can retrieve issues for specific repository or for entire organization. Since GitHub API considers pull requests as issues, users can use `github.issues.is_pr` field to filter for only pull requests. 

All issues including `closed` are retrieved by default. If users want to retrieve only `open` requests, you need to change `State` parameter to `open`.

To use this integration, users must use GitHub Apps or Personal Access Token with `read` permission to repositories or organization. Refer to [GitHub Apps Permissions Required](https://docs.github.com/en/rest/overview/permissions-required-for-github-apps?apiVersion=latest) and [Personal Access Token Permissions Required](https://docs.github.com/en/rest/overview/permissions-required-for-fine-grained-personal-access-tokens?apiVersion=latest) for more details.

**Note**: The Issues API can fetch a maximum of 30,000 issues when querying at the organization level. No limitation exists when querying for the repository level.

**Note**: Ensure the GitHub Personal Access Token includes following fine-grained permission for the repository:
- At least `Read-only` permission on Issues
- At least `Read-only` permission on Metadata
If misconfigured, the integration could run successfully without any data being processed. Alternatively, you might encounter an error like `⁠GET: server returned a 404 (Not Found)`.

#### Upgrading to version 2.32.0

Version 2.32.0 recreates the latest-issues transform with destination index `logs-github_latest.dest_issues-2` so the additional Issues API field mappings can take effect. The `logs-github_latest.issues` alias moves to the new index when it is created. The transform rebuilds the latest issue state from retained documents in `logs-github.issues-*`; source documents that have expired cannot be recovered this way.

The previous destination index, `logs-github_latest.dest_issues-1`, is not deleted automatically. After upgrading, verify that the transform has caught up and the alias points to the new index. Before removing the old index, preserve any issue records that are no longer available in the source data stream and take a snapshot if needed. Once the new index contains the records you need, delete only `logs-github_latest.dest_issues-1`. Keeping both destination indices can produce duplicate results and field type conflicts in wildcard queries.

{{fields "issues"}}

{{event "issues"}}

### Security Advisories

The GitHub Security Advisories datastream lets you retrieve reviewed and unreviewed global security advisories from the GitHub advisory database. Check [Working with security advisories](https://docs.github.com/en/code-security/security-advisories) for more details.

To use this integration, you may [create a fine-grained personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token) (GitHub App user access tokens, GitHub App installation access tokens, Fine-grained personal access tokens). This fine-grained token does not require any permissions. Authentication is not required when accessing data from public repositories, so you can leave the API key field blank in that case.

{{fields "security_advisories"}}

{{event "security_advisories"}}

### Members

The GitHub Members data stream collects a snapshot of all organization members and their security-relevant attributes using the [GitHub GraphQL API](https://docs.github.com/en/graphql). Each collection cycle produces one document per member, making this an entity inventory stream suited for identity analytics, entity risk scoring, and SIEM identity graphs.

Data collected per member includes: organization role (MEMBER or ADMIN), two-factor authentication enrollment status (optional, see below), full profile attributes (name, email, company, location, bio), and team memberships including the member's role within each team (MAINTAINER or MEMBER).

The data stream issues two GraphQL queries per collection cycle against `POST https://api.github.com/graphql`:

1. **`organization.membersWithRole`** — paginated list of all org members with their role and 2FA status.
2. **`organization.teams`** (with nested `team.members`) — paginated list of all teams and their members, used to populate team membership. For each team where the member is a `MAINTAINER`, the pipeline sets `user.entity.relationships.administers.entity.id` to that team's GitHub node id. The same id is `entity.id` on the teams data stream.

**Authentication:** This data stream requires a **Classic Personal Access Token (PAT)**. Fine-grained PATs do not support the `admin:org` scope or the `membersWithRole` GraphQL query reliably and cannot be used.

The required scopes depend on which fields you want to collect:

| Scope | Required? | Data unlocked |
|---|---|---|
| `read:org` | **Required** | Member roster (`role`, member list) and team memberships |
| `read:user` | **Required** | Profile fields: `name`, `email`, `company`, `location`, `bio`, `pronouns`, `avatarUrl`, `websiteUrl`, `twitterUsername`, `createdAt`, `updatedAt`, and boolean flags (`isSiteAdmin`, `isEmployee`, `isHireable`, etc.) |
| `admin:org` | Optional | `hasTwoFactorEnabled` MFA status. The token holder must also be an **organization owner**. Without this scope the field is omitted rather than set to `false`. Enable the **Collect MFA Status** option in the integration config alongside this scope. |

To generate a Classic PAT: navigate to **GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic)**, select the scopes above, then paste the generated token into the **Personal Access Token** field of the integration.

**SAML SSO organizations:** If the organization enforces SAML single sign-on, the token must be explicitly authorized for the organization after creation. On the token list page, click **Configure SSO** next to the token, then click **Authorize** next to the organization name. Without this step the API returns a SAML enforcement error regardless of which scopes are selected.

Refer to [Creating a personal access token (classic)](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-personal-access-token-classic) and [Scopes for OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps) for more details.

**Note:** GitHub App bot accounts (login ending in `[bot]`) are excluded by default. Enable the **Include Bot Accounts** option to include them.

**Note:** The `billing_manager` organization role is only available via the REST API (`GET /orgs/{org}/memberships/{username}`) and is not returned by the GraphQL `membersWithRole` query. Members with this role appear with role `MEMBER` in this data stream.

**Note:** For GitHub Enterprise Server, override the **API URL** setting to point to your GHES instance (e.g. `https://github.example.com/api`). This data stream appends `/graphql` to the API URL, and GHES serves GraphQL at `<HOSTNAME>/api/graphql` — the `/api/v3` prefix used by the REST-based data streams does not apply here.

{{fields "members"}}

{{event "members"}}

### Teams

The GitHub Teams data stream collects one document per organization team using the [GitHub GraphQL API](https://docs.github.com/en/graphql) `organization.teams` query. Each document is a generic entity (`event.kind: asset`). It does not set `user.*` fields, so team documents do not create user entities.

`entity.id` is the team's GitHub node id (for example `T_kgDOAABBCC`). That value is the same id written to `user.entity.relationships.administers.entity.id` on the member document of each maintainer of the team. `github.teams.combined_slug` keeps the `org/team-slug` value, which can change on rename.

**Authentication:** Classic personal access token with the `read:org` scope. Fine-grained PATs are not supported. For GitHub Enterprise Server, set **API URL** to the instance API root (for example `https://github.example.com/api`). This data stream calls `<API URL>/graphql`.

{{fields "teams"}}

{{event "teams"}}

### Dependencies

The Dependencies data stream collects the software dependency inventory of GitHub repositories. For every selected repository it asks GitHub for a Software Bill of Materials (SBOM) in SPDX 2.3 format using the [REST API](https://docs.github.com/en/rest/dependency-graph/sboms), and stores it as one document in the `github.dependencies` data stream.

This data stream needs Elastic Agent 9.5.7 or later on the 9.5 line, or 9.6.0 or later, and therefore the integration requires Kibana 9.5.7 or later on the 9.5 line, or 9.6.0 or later. Version 3.1.0 is the last version of the integration for earlier Kibana versions.

#### Compatibility

* GitHub.com (`https://api.github.com`) is the only tested target.
* GitHub Enterprise Server is not supported. No published version of it has the asynchronous SBOM endpoints that this integration needs.
* Elastic Agent 9.5.7 or later on the 9.5 line, or 9.6.0 or later. Earlier versions of Elastic Agent cannot download the SBOM report, because they fail when they follow the redirect to the download location.

#### How it works

The integration uses only the asynchronous SBOM report flow of the GitHub REST API:

1. It lists the repositories to collect: all repositories of an organization, or the repositories you name.
2. For each repository it asks GitHub to generate an SBOM report.
3. It checks the report every `Report check interval` (10 seconds by default) until GitHub says it is ready. Reports are usually ready within 10 seconds.
4. It downloads the report from the temporary download location that GitHub gives. The access token is not sent to that location.
5. It writes one document with the SBOM, plus the repository details and the report details. The ingest pipeline converts the field names of the SBOM from camelCase to snake_case (`versionInfo` becomes `version_info`, `SPDXID` becomes `spdxid`, `spdxElementId` becomes `spdx_element_id`). The values are not changed.

A full collection of all selected repositories is called a sweep. A new sweep starts every `Interval` (24 hours by default). Sweeps never overlap: if a sweep takes longer than the interval, the next sweep starts after it ends. The integration does not skip repositories that did not change. Every sweep stores a new snapshot of every selected repository.

The integration saves its progress, so that a restart continues the sweep and the reports that were requested but not yet downloaded. The saved progress is small: the number of repositories already handled and the list of pending reports. A sweep that stopped with an error is resumed: the Elastic Agent keeps the last saved progress when the run stops with an error, so the next interval continues the same sweep (with its start time and its pending reports) after the repositories that were already handled. If the set of repositories changes between a restart and the resumed sweep, a repository can be collected twice or be skipped until the next sweep.

When GitHub says that a rate limit is used up, the integration waits for the time that GitHub gives in the response headers. It does not use fixed limits.

#### What data does the Dependencies data stream collect?

The `dependencies` data stream has two kinds of documents:

* SBOM documents (`event.kind: asset`, without `event.outcome`): one document per repository and sweep. The document holds the SBOM in `github.dependencies.sbom`, with values as received and field names converted to snake_case, for example `version_info` and `license_concluded` (the `relationships` are stored but not searchable), details of the repository in `github.dependencies.repository`, and details of the report in `github.dependencies.snapshot`. A repository without dependencies still produces a document that holds only the entry for the repository itself.
* Error documents (`event.kind: event`, `event.outcome: failure`): one document for each repository or report that could not be collected. `error.type` tells in which step the failure happened (`discover_repositories`, `get_repository`, `generate_report`, `fetch_report`, `report_timeout`, `sbom_too_large`, `repository_archived` or `configuration`). `error.message` explains the failure. `sbom_too_large` means that the SBOM has more objects in arrays than Elasticsearch accepts, see the Very large SBOMs section. `repository_archived` means that a repository in **Repositories** is archived and **Include archived repositories** is off, so it was skipped. A failure is never written as an empty SBOM.

#### Supported use cases

* Find which repositories contain a package at a version, for example during a supply chain incident.
* Keep an inventory of the dependencies and licenses of all repositories of an organization.
* Check that SBOM generation works for every repository: a repository with no document, or with an error document, was not collected.

#### Search for a package at a version

Each SBOM document stores all packages of one repository as an array of objects. Elasticsearch flattens such an array. A search for the package name in `github.dependencies.sbom.packages.name` together with the version in `github.dependencies.sbom.packages.version_info` can therefore match a repository that has the name in one package and the version in another package.

To avoid this, every document has the field `github.dependencies.snapshot.package_name_versions`. It has one keyword value per package, built as `name@version_info`, for example `lodash@4.17.21`. When a package has no `version_info`, the value is only the package name. A search for one value always matches one package.

KQL:

```
github.dependencies.snapshot.package_name_versions: "lodash@4.17.21"
```

ES|QL:

```
FROM logs-github.dependencies-*
| WHERE MV_CONTAINS(github.dependencies.snapshot.package_name_versions, "lodash@4.17.21")
| KEEP github.dependencies.repository.full_name
```

#### ECS package fields

Each SBOM document also has the ECS fields `package.name`, `package.version`, `package.type`, and `package.license`, so that the data works with ECS based searches, dashboards, and rules. They are lists with the values of all dependencies of the repository:

* `package.name`: the `name` of each package.
* `package.version`: the `version_info` of each package.
* `package.type`: the package ecosystem, taken from the purl of the package (`npm`, `golang`, `maven`, `pypi`, `cargo`, `gem`, `nuget`, `composer`, `pub`, `githubactions`, and so on).
* `package.license`: `license_concluded`, or `license_declared` when there is no concluded license. The value `NOASSERTION` is left out.

Every list has no duplicates and no empty values, so a repository with 200 packages of the same ecosystem has one `package.type` value. The root entry of the SBOM (the entry that the document `DESCRIBES`, which is the repository itself) is not a dependency, so it is not in these lists. It stays in `github.dependencies.sbom.packages`. `package.reference` is not set: GitHub does not give a URL for a dependency (`download_location` is `NOASSERTION`), and a purl is not a URL.

The lists are independent of each other. The position of a name in `package.name` does not match the position of its version in `package.version`. **A search for a package name together with a version must use `github.dependencies.snapshot.package_name_versions`, not `package.name` and `package.version`**, otherwise it can match a repository that has the name and the version in different packages. Use `package.name`, `package.type` and `package.license` alone for questions such as "which repositories use a Go module" or "which repositories use a package with a GPL license".

`package.license` holds SPDX license identifiers and SPDX expressions exactly as GitHub reports them, for example `MIT`, `GPL-2.0-or-later` or `MIT OR GPL-3.0`. A search for "GPL" must therefore use a pattern and not an exact value:

KQL:

```
package.license: *GPL*
```

ES|QL (the fields are lists, so an `==` or `LIKE` comparison on the list itself does not match. Use `MV_CONTAINS` for one exact value, or `MV_EXPAND` before a pattern):

```
FROM logs-github.dependencies-*
| WHERE MV_CONTAINS(package.license, "GPL-3.0-only")
| STATS repositories = COUNT_DISTINCT(github.dependencies.repository.full_name)

FROM logs-github.dependencies-*
| MV_EXPAND package.license
| WHERE package.license LIKE "*GPL*"
| STATS repositories = COUNT_DISTINCT(github.dependencies.repository.full_name) BY package.license
```

Each sweep adds one document per repository, so count distinct repositories when the time range covers more than one sweep.

Limits of this search:

* `version_info` is what GitHub reports. It can be a range such as `^2.0.0`, or a branch name, and about 1% of the packages have no version. The values are only as exact as the data of GitHub.
* Versions are text. You cannot search for a version range such as lodash below 4.17.21.
* Packages are not stored as `nested` objects. A `nested` mapping would reject SBOMs with more than 10,000 packages by default, and ES|QL does not support it.

#### Latest SBOM of each repository

Each sweep stores a new SBOM document for every repository, so the `github.dependencies` data stream holds one document per repository and sweep. The package also installs a transform, `logs-github.latest_dependencies-default-1.0.0`, that keeps only the newest SBOM of each repository in a separate index. Use it for questions about the current inventory, such as "which repositories use package X now?", without counting a repository once for each sweep.

* Source: `logs-github.dependencies-*`, SBOM documents only (`event.kind: asset`). Error documents (`event.kind: event`) are not copied, so a repository whose latest collection failed keeps its last good SBOM in the latest index, and its error document stays in the data stream.
* Key: `github.dependencies.repository.id`, the numeric repository ID, which does not change when a repository is renamed. The unique key also has `data_stream.namespace`, so there is one document per repository and namespace in the latest index, the one with the newest `event.ingested`, see Namespace below.
* Destination index: `logs-github_latest.dest_dependencies-1`. Query it through the alias `logs-github_latest.dependencies`, for example `FROM logs-github_latest.dependencies`. The documents have the same fields as the source documents. They have `labels.is_transform_source: false`, and the source documents have `true`.
* Retention: a document is deleted from the latest index when its `event.ingested` is more than 30 days old (`retention_policy.time.max_age: 30d`). A repository that no sweep collected for 30 days, for example a deleted or archived repository, leaves the latest index that way. **The retention must be longer than the collection interval** (24 hours by default, plus the duration of a sweep). If you set the interval to 30 days or more, the latest index becomes empty between two sweeps. Keep the interval well below the retention. The transform does not change the retention of the data stream, which is 30 days by default.
* Namespace: the transform reads the data streams of all namespaces, and the destination index is shared by them. The field `data_stream.namespace` is a `keyword` in the destination index (it is a `constant_keyword` in the data stream), so documents of every namespace are accepted. Each namespace keeps its own newest SBOM of each repository: a repository that you collect in two namespaces has two documents in the latest index, one for each namespace, and a query that counts repositories must count distinct `github.dependencies.repository.id` values, as the dashboard does. This differs from the other latest transforms of this package, which still accept one namespace only.
* Index settings: the destination index is a separate index. A setting that you change on the data stream, for example `index.mapping.array_objects.limit` (together with `Maximum objects in arrays`), is not applied to it. Apply the same setting to `logs-github_latest.dest_dependencies-1`, because it holds the same large SBOM documents.
* Frequency: the transform checks for new SBOM documents every 30 seconds, and reads only documents that were ingested more than 120 seconds before. A new SBOM is in the latest index a few minutes after it is collected.
* Page size: SBOM documents can be very large (the largest seen has about 8.5 MB and 45,000 objects in arrays), so the transform reads 10 documents at a time (`max_page_search_size: 10`, the lowest value that Elasticsearch accepts) instead of the default 500.

#### Dashboard

The package installs the dashboard **[Logs GitHub] Dependency inventory**. Panels about the current inventory read the latest index `logs-github_latest.dependencies`, so they show each repository with its newest SBOM, once for each namespace. The counts of repositories count distinct repository IDs, so a repository that you collect in two namespaces counts once. Panels about collection sweeps and errors read `logs-github.dependencies-*`, because the latest index has neither error documents nor the sweep history. The sections are:

* Collection overview: the repositories in the latest index and the package entries in their SBOMs (latest index, one value for each repository: the larger count when its namespaces differ; the count includes the entry for the repository itself), error documents, repositories with errors, SBOM documents and minutes since the last document (data stream), and a table of the collection sweeps (data stream).
* Packages (latest index): repositories by package ecosystem (`package.type`), repositories by package license, the most used packages, and the repositories with the most SBOM package entries.
* Package search (latest index): a table of repositories with their visibility, filtered by the **Package at version (name@version)** control, which uses `github.dependencies.snapshot.package_name_versions`. The controls list values from the time range of the dashboard.
* Raw data (latest index): a saved search of the SBOM documents in the latest index, with the repository visibility and the namespace in its columns (a repository that you collect in two namespaces has a row for each). Expand a row to inspect the complete document, including its JSON. Package versions and licenses are independent lists. Use the name@version field to identify a specific package version.
* Errors (data stream): error documents by `error.type`, and a table of the repositories with errors, with the repository visibility, the HTTP status and the message.

The dashboard opens with a time range of 30 days, which matches the retention of the latest index. All panels follow the time range of the dashboard. The latest index holds the newest SBOM of each repository collected in the last 30 days, so with 30 days the panels that read it show the whole latest index. A shorter range shows only the repositories whose newest SBOM was generated in that range (`@timestamp` is the SBOM creation time, or the collection time when the SBOM has none). The panels that read the data stream count the sweeps of the time range: with 30 days they count the sweeps of the last 30 days, which is also the default retention of the data stream, and a shorter range shows fewer sweeps (one day is one sweep with the default interval of 24 hours). The controls filter by repository, package ecosystem, package license and package at a version. They list the values of the documents in the time range of the dashboard, so with a shorter range they do not list repositories that were collected earlier. The package panels group by package values and can be slow over many repositories.

#### Requirements

* A GitHub personal access token:
  * Fine-grained token (preferred): resource owner is the organization, access to all repositories, and the repository permissions **Contents: read** and **Metadata: read**. If the organization requires approval of fine-grained tokens, an owner must approve it. One fine-grained token covers one organization.
  * Classic token: scope `repo`. This also gives write access, because GitHub has no read-only scope for private repositories. If the organization uses SAML single sign-on, authorize the token for the organization. Without that, GitHub answers 404 or 403, and organization listings can silently miss repositories.
  * GitHub App installation tokens expire after one hour and are not supported.
* The dependency graph must be enabled on the repositories. It is off by default, also for public repositories. Organization owners can enable it for many repositories with a security configuration. It does not need a GitHub Advanced Security license. Repositories without it cannot produce an SBOM.
* Network access from Elastic Agent to `api.github.com:443` and to the SBOM download host. At the time of writing this is `dgpproduction.blob.core.windows.net:443`. GitHub does not document it, so `*.blob.core.windows.net:443` is the safer entry. Proxy and TLS settings of the integration apply to both hosts.

#### Deployment

The `dependencies` data stream works with Elastic Managed and with Elastic Agent-based installations. Elastic Managed deployments need the managed Elastic Agent in version 9.5.7 or later on the 9.5 line, or 9.6.0 or later.

#### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

#### Set up steps in GitHub

1. Enable the dependency graph on the repositories to collect.
2. Create the access token described in Requirements.

##### Vendor resources

- [REST API endpoints for software bill of materials (SBOM)](https://docs.github.com/en/rest/dependency-graph/sboms)
- [About the dependency graph](https://docs.github.com/en/code-security/concepts/supply-chain-security/about-the-dependency-graph)
- [Permissions required for fine-grained personal access tokens](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens)
- [Rate limits for the REST API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)

#### Set up steps in Kibana

1. In Kibana, go to **Management** → **Integrations** and add the **GitHub** integration.
2. Enter the **Access token**.
3. Select the repositories in one of two ways. Set exactly one of them. If you set both or none, or if you set **Include repositories** or **Exclude repositories** together with **Repositories**, the integration writes one error document with the type `configuration` and stops. Values of zero for the report settings are rejected in the same way. A page size outside 1 to 100 is not rejected: the nearest value from 1 to 100 is used.
   * **Organization**: collects every repository that the organization owns and the token can access, including forks that the organization owns. Archived repositories are skipped unless you turn on **Include archived repositories** (see the settings table in the next step). Forks owned by other accounts are never collected. Optionally set **Include repositories** and **Exclude repositories** with exact repository names, without the owner. Letter case is ignored, as on GitHub. A repository in both lists is excluded. A skipped archived repository gets no request and no document, like an excluded repository. The integration also keeps only repositories whose owner is the organization, so a repository of another account is never collected even if GitHub lists it.
   * **Repositories**: a list of `owner/repository` names. An entry must be `owner/repository`. The owner can have letters, digits and hyphens, and the repository name can have letters, digits, hyphens, underscores and dots. Any other value is a configuration error. The organization name is checked in the same way. An archived repository in the list gets one error document with the type `repository_archived` and no report request, unless you turn on **Include archived repositories**.
4. Optionally change the other settings:

| Setting | Default | Meaning |
|---|---|---|
| Include archived repositories | off | Archived repositories are skipped by default. GitHub often has no dependency graph for them (404), so turning this on collects their inventories but also produces more error documents. This is an advanced setting. |
| Interval | `24h` | Time between two sweeps. |
| Report check interval | `10s` | Time between two checks of a report that is not ready. Each check uses one request from the GitHub rate limit. |
| Pending report timeout | `6h` | A report that is still pending when it is checked after this time (counted from the report request) is dropped and an error document is written. A report is never dropped without a check, so a long rate limit wait does not drop reports. Keep it above one hour (the longest rate limit wait) and below one week (the time GitHub keeps a report). This setting is hidden by default and can be changed under advanced options. |
| Maximum pending reports | `50` | Reports that are requested and not yet downloaded. No more reports are requested until some are downloaded. |
| Maximum tries per request | `3` | Tries for one repository or report before an error document is written. Rate limit pauses are not counted. |
| Page size | `100` | Repositories per page when an organization is listed. A value outside 1 to 100 is replaced by the nearest value from 1 to 100. |
| HTTP client timeout | `60s` | Timeout of one request. |
| Enable request tracing | off | Debug only. On Elastic Agent 9.5.7 and 9.6.0 the trace contains the signed download URL, which is valid for 5 minutes. |

#### Validation

After the first sweep, open Discover and select the `logs-github.dependencies-*` data view. You should see one SBOM document for each selected repository. Filter on `event.outcome: failure` to see the repositories that could not be collected. A few minutes later, `FROM logs-github_latest.dependencies | STATS COUNT(*)` returns the number of repositories that have an SBOM, one document for each.

#### Troubleshooting

- No data after the integration was added: a sweep of many repositories takes time. GitHub has been observed to allow about 100 report requests per minute (this limit is not documented), and every report needs at least one more request from a budget of 5,000 per hour. A sweep of 6,000 repositories takes more than an hour.
- `generate_report` error with status 404: GitHub answers 404 when the repository does not exist, when the token has no access to it, when the repository was renamed, or when the dependency graph is disabled for it. The integration does not make an extra request to tell these apart. Archived repositories and forks often return 404. Archived repositories are skipped by default, so this mostly concerns forks, and archived repositories when **Include archived repositories** is on.
- `fetch_report` error with status 404: the report does not exist or has expired.
- Status 401 (`Bad credentials`): the token is invalid, revoked, or expired. The integration writes exactly one error document, and the input goes into a degraded state. The Elastic Agent keeps the progress that it saved before the error, so the next interval continues the same sweep (it does not start a new one) and the repositories handled before the error get no new document in that run. This is the same for every failure that stops the run: configuration errors, a next page URL outside the API URL, and an organization with no selected repository. It does not try the other repositories with a bad token.
- An error document without a status code (`http.response.status_code` is missing), for example `no such host` or `connection refused` in `error.message`: the request got no answer from GitHub or from the report download host. The integration tries the request again up to `Maximum tries per request` times, then writes the error document (`discover_repositories` stops the run, as for status 401). Check the network, the proxy and the API URL.
- Status 403 that is not a rate limit: the token has no permission, or SAML single sign-on is not authorized for the token.
- `report_timeout` error: a check made after `Pending report timeout` still showed that GitHub had not finished the report. The repository is collected again in the next sweep.
- Download errors on Elastic Agent older than 9.5.7 or 9.6.0 (`http: read on closed response body`): upgrade Elastic Agent.
- Documents are missing and the Elastic Agent logs show errors from the Elasticsearch output with status 413: the SBOM is larger than Elasticsearch accepts. See the Very large SBOMs section.
- An error document with `error.type` `sbom_too_large`: the SBOM has more objects in arrays than `Maximum objects in arrays` (default 50,000, the Elasticsearch limit `index.mapping.array_objects.limit`). The SBOM was not stored. See the Very large SBOMs section for the remedies.
- A repository has no document and no error document: its SBOM was most likely rejected by Elasticsearch after the integration sent it, for example because of indexing pressure, so the integration cannot write an error document for it. Check three places. First, search the Elastic Agent logs for `es_rejected_execution_exception` (indexing pressure) and for status 413 (request too large). Second, read the failure store with the `::failures` selector, `FROM logs-github.dependencies-*::failures | KEEP @timestamp, error.type, error.message, document.source`. The repository is inside the stored source document in `document.source`. A `document_parsing_exception` for the object-array limit should not appear when `Maximum objects in arrays` matches the Elasticsearch limit. Third, make sure the repository is not in `Exclude repositories` and that the sweep finished. See the Very large SBOMs section for the causes and remedies.

#### Performance and scaling

* Output size: one document has about the size of its SBOM. Small repositories give a few KB, a repository with 4,000 packages about 3 MB, and the largest SBOM seen (28,000 packages, 248,000 relationships) about 72 MB. For 5,600 repositories, expect roughly 0.5 to 1.6 GB of JSON per sweep.
* Large documents: Elasticsearch limits what it accepts for one document and one request. See the Very large SBOMs section.
* Run limit: one run of the input can make at most 100,000 evaluation steps. A step is one API request or one wait. A sweep needs about 3 steps per repository (one to request the report, one or two to check it) plus about 60 steps for listing 6,000 repositories and a few waits for rate limits, so about 18,000 steps for 6,000 repositories. If a sweep still reaches the limit, the run ends, the saved progress is kept, and the rest of the sweep continues at the next interval. Reports that stay pending for a long time use more steps, one per check.
* Memory: Elastic Agent holds the downloaded report and its decoded form in memory while it handles one repository. The largest report seen was 72 MB.
* Retention: every sweep stores a new snapshot of every repository. The data stream keeps 30 days of data by default, using an ILM policy on stacks with ILM and a data stream lifecycle on Serverless. Change the retention to match your needs. The latest index keeps a repository for 30 days after its newest SBOM was ingested, see Latest SBOM of each repository. The `_id` of a document is built from the repository ID and the report namespace, so the same report delivered twice is stored once.
* GitHub rate limits: the token shares the `core` rate limit (5,000 requests per hour) with other users of the same token. Other GitHub data streams that use the same token reduce the budget.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

#### Very large SBOMs

A few repositories have a very large SBOM. One document has about the size of its SBOM, and the largest SBOM seen has about 28,000 packages and about 72 MB. Elasticsearch has limits that such a document can reach. The numbers in this section were observed in one test on an Elastic Cloud Serverless project with Elastic Agent 9.6.0. They are observations, not guarantees.

##### The two limits

* Indexing pressure: Elasticsearch limits the memory used by the indexing requests that are running. A document needs about 4.8 times its size in memory. A document of about 72 MB was rejected even when it was the only document in the request, with `es_rejected_execution_exception` (the message includes `rejected execution of primary operation` and `max_primary_bytes=322122547`). On Serverless, the limit grows with the project (161 MB on a first run and 322 MB later) and you cannot change it. Elastic Agent does not retry the request. The rejection appears only in the Elastic Agent log. There is no document and no error document.
* Object-array limit: the setting `index.mapping.array_objects.limit` (default 50,000) caps the number of objects in all arrays of one document. Every object that is an element of an array counts: the entries of `packages`, the `external_refs` of every package, and the entries of `relationships`. In one test on Serverless, an SBOM with exactly 50,000 such objects was accepted and one with 50,001 was rejected. The count is the same when a field is not indexed (`enabled: false`), so `relationships` and `external_refs` count even if they were not indexed. Arrays of strings do not count. A repository with about 12,900 packages (about 9.7 MB) went over the limit. Elasticsearch sends such a document to the data stream failure store (`logs-github.dependencies-<namespace>::failures`) with `document_parsing_exception` ("The total number of objects across all arrays in the document has exceeded the allowed limit of [50000]"), and the data stream gets no document. On Serverless you cannot change this setting. **The integration checks this limit itself**, see "SBOMs over the object-array limit" below.

##### SBOMs over the object-array limit

The integration counts the objects in arrays of every SBOM before it sends it. It counts the objects in every array at the top level of the SBOM and in the arrays inside the objects of those arrays (for example `packages`, `relationships` and the `external_refs` of each package), so an array that GitHub adds to the SBOM later is counted too. Precisely: the count is the number of objects that are elements of a top-level array, plus the number of objects that are elements of an array that is a direct field of one of those objects. Arrays inside other objects (for example a field that is an object with an array) and deeper levels are not counted, because SPDX 2.3 has none. When the count is above `Maximum objects in arrays` (advanced setting, default 50,000), the integration writes an error document instead of the SBOM, so the repository is not lost silently. The error document has `event.kind: event`, `event.outcome: failure` and `error.type: sbom_too_large`. Its `error.message` says how many objects the SBOM has and which limit it is over. It has the repository, the sweep, the SBOM metadata (`spdx_version`, `name`, `document_namespace`, `creation_info`) and the counts `github.dependencies.snapshot.package_count`, `relationship_count` and `array_object_count`. It does not have any array of the SBOM: every top-level field that is an array (`packages`, `relationships` and any other) is left out, and the other fields are kept. A repository has one document in a sweep: either the SBOM or this error document. The SBOM documents also have `array_object_count`, so you can see which repositories are close to the limit.

To find these repositories, search for `error.type: sbom_too_large`, or use the errors table of the dashboard.

* If you raised `index.mapping.array_objects.limit` on a self-managed deployment or Elastic Cloud Hosted, set `Maximum objects in arrays` to the same value.
* The count covers the SBOM only. It assumes that nothing else in the document is an array of objects (the Elastic Agent, ECS and repository fields have none today), so there is no headroom: an SBOM with exactly 50,000 objects is accepted. The `repo-at-limit` script test of the package is the canary for this assumption.
* `0` turns the check off. Elasticsearch then rejects such an SBOM and it goes to the failure store, as described in The two limits. A negative value is a configuration error.
* The check does not look at the size of the document. A large SBOM below the object limit can still be rejected because of indexing pressure (see The two limits).

##### `relationships` is stored but not searchable

`github.dependencies.sbom.relationships` is stored in the document source (with snake_case field names), but it is not indexed (`enabled: false`). You can see it in the document view of Discover, but you cannot search it, and ES|QL cannot return it (it comes back as `null`). You cannot aggregate on its fields either, for example `relationship_type`. The number of entries is in `github.dependencies.snapshot.relationship_count`. The package search does not need relationships. Not indexing them saves index size and mapping work, but it does not lower the object count for the limit above.

##### Documents lost together with a large one

With the default output settings, Elastic Agent sends many documents in one bulk request. Elasticsearch rejected the whole bulk request that contained the 72 MB document, so 10 small repositories in the same request were lost too. They also have no document and no error document, only Elastic Agent log lines.

To avoid this, use a dedicated Elasticsearch output that sends one document per request:

1. In Kibana, go to **Fleet** → **Settings** → **Outputs** and select **Add output**.
2. Select the type **Elasticsearch**. Copy the host and the authentication settings of your current output. On Serverless and Elastic Cloud Hosted, the new output needs the same host and the same credentials or API key as the default output.
3. Set the performance preset to **Custom** and enter this in **Advanced YAML configuration**:

   ```yaml
   bulk_max_size: 1
   queue.mem.events: 32
   queue.mem.flush.min_events: 1
   queue.mem.flush.timeout: 1s
   ```

   `queue.mem.events` must be at least 32. A lower value makes the Elastic Agent component fail.
4. In the agent policy of this integration, select the new output as **Output for integrations**.

Changing the output restarts all inputs of the policy and starts a new collection, so a new collection starts and the repositories get another document. On Serverless, the default (preconfigured) output allows only a change of its preset and YAML, so a new output is the clean way. With this output, a sweep of about 1,000 repositories took about 35 minutes in our measurement, with no throttling.

The output does not help with the large document itself. It is still rejected, but it no longer takes other repositories with it.

##### Find the repositories that are missing

* Count the repositories with a document, and compare the count with the number you expect. In ES|QL:

  ```
  FROM logs-github.dependencies-*
  | STATS repositories = COUNT_DISTINCT(github.dependencies.repository.full_name) BY event.kind
  ```

  The dashboard shows the same counts. To compare names, list the repositories that have a document and check your expected list against it:

  ```
  FROM logs-github.dependencies-*
  | STATS documents = COUNT(*) BY github.dependencies.repository.full_name
  | SORT github.dependencies.repository.full_name
  ```

* Search the Elastic Agent logs for `es_rejected_execution_exception`.
* Read the failure store with the `::failures` selector. The repository is inside the stored source document:

  ```
  FROM logs-github.dependencies-*::failures
  | KEEP @timestamp, error.type, error.message, document.source
  ```

##### Remedies

* Add the repositories that cannot be indexed to `Exclude repositories`, so the integration does not collect them. This works with `Organization`. With `Repositories`, remove them from the list.
* Or collect them with a separate agent policy and output. For example, create a policy with this integration in explicit mode that lists only the large repositories (`owner/repository`), and send it to a self-managed or Elastic Cloud Hosted deployment where you can raise the limits below.
* On self-managed Elasticsearch and Elastic Cloud Hosted, you can raise `index.mapping.array_objects.limit` with the index settings of the `logs-github.dependencies@custom` component template. This was not tested.
* General Elasticsearch behavior, not tested with this integration: the indexing pressure limit is set with `indexing_pressure.memory.limit`. A request must also be at most `http.max_content_length` bytes (100 MB by default, a static setting in `elasticsearch.yml`, or in the user settings on Elastic Cloud Hosted), otherwise Elasticsearch answers with status 413. You might not be able to change this setting on Serverless.

#### API usage

These APIs are used by the Dependencies data stream:

* `GET /orgs/{org}/repos`: lists the repositories of an organization (organization mode).
* `GET /repos/{owner}/{repo}`: reads a repository (repository list mode).
* `GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report`: asks for an SBOM report.
* `GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}`: checks the report. When it is ready GitHub redirects to a temporary download location. The integration sets `resource.redirect.forward_headers: false`, so the access token is never sent to the download location (accepted by Elastic Agent 9.5.7 and later).

The synchronous endpoint `GET /repos/{owner}/{repo}/dependency-graph/sbom` is deprecated by GitHub and is never used.

#### Dependencies fields

{{fields "dependencies"}}

#### Dependencies sample event

In the sample event below, Elasticsearch lists the values of an array of objects per field. The documents keep the array of objects as received.

{{event "dependencies"}}

{{ ilm }}
