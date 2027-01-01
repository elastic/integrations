# Red Canary Integration for Elastic

## Overview

The Red Canary integration collects:

1. **Endpoint telemetry** from the [Canary Exporter](https://docs.redcanary.com/docs/export-data-from-red-canary) (standardized EDR events via AWS S3/SQS).
2. **Confirmed detections** from the Red Canary REST API (`GET /openapi/v3/detections`), polled on a schedule into a dedicated data stream.

### Compatibility

- Red Canary Canary Exporter (standardized format) for the `edr` data stream
- Red Canary OpenAPI v3 (`/openapi/v3/detections`) for the `detection` data stream
- Supported EDR platforms for Canary Exporter: CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint, Palo Alto Cortex XDR, Broadcom Carbon Black, Trend Micro Vision One, Jamf Protect, Red Canary Linux EDR

### How it works

**EDR telemetry (`edr`)**

1. Canary Exporter writes standardized telemetry to a customer-managed S3 bucket.
2. S3 event notifications are sent to an SQS queue (recommended).
3. Elastic Agent reads from SQS (or polls S3) using the `aws-s3` input.

**Detections (`detection`)**

1. Elastic Agent polls `https://<subdomain>.my.redcanary.co/openapi/v3/detections` using the CEL input.
2. Authentication uses the `X-Api-Key` header with a portal-generated API token.
3. Results are paginated via `links.next` and tracked with a `since` cursor based on `confirmed_at`.
4. Default poll interval is **5 minutes**.

For confirmed detections, the integration derives the Elasticsearch document ID from the configured portal host and the detection ID. Different portals can use the same detection ID. Within a single backing index, the first copy is kept; later copies with the same ID do not update it. A replay after rollover can create another document.

## What data does this integration collect?

### `edr` — Canary Exporter telemetry

Standardized endpoint telemetry event types such as `process_start`, `process_end`, `network_connection`, file events, registry events, and related endpoint activity.

### `detection` — Confirmed detections (REST API)

Analyst-confirmed detections from Red Canary MDR, including headline, severity, classification, affected host/user, acknowledgment, and remediation status.

| Data stream | Source | Index pattern |
|-------------|--------|---------------|
| `edr` | Canary Exporter via S3/SQS | `logs-redcanary.edr-*` |
| `detection` | REST API `/openapi/v3/detections` | `logs-redcanary.detection-*` |

### Supported use cases

- Threat hunting across endpoint telemetry
- SIEM correlation of confirmed MDR detections with other Elastic Security data
- Incident investigation using detection severity, host, and user context

## What do I need to use this integration?

### For EDR telemetry

1. Red Canary account with Canary Exporter enabled
2. AWS S3 (+ recommended SQS) and credentials for the agent
3. Canary Exporter configured for the standardized stream format

### For detections (REST API)

1. Red Canary portal subdomain (for example `https://example.my.redcanary.co`)
2. API authentication token from Profile → Generate API Authentication Token
3. A user role on that token that can read detections

## How do I deploy this integration?

This integration supports both Elastic Managed and Agent-based installations. Elastic Managed collection is available for the `detection` (REST API) data stream only; the `edr` (AWS S3/SQS) data stream requires Agent-based installation.

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

### Onboard / configure — detections

1. In Fleet, add the **Red Canary** integration.
2. Enable **Collect Red Canary detections via REST API**.
3. Set **URL** to your portal base URL (no `/openapi/v3` path), for example `https://example.my.redcanary.co`.
4. Paste the API key.
5. Keep **Interval** at `5m` unless you need a different poll rate.
6. Optionally, enable **Collect endpoint sensor IDs** under advanced options. The API key must have permission to read endpoints.
7. Save and apply to an agent policy.

When enabled, each new detection with a valid affected endpoint ID adds a request to `GET /openapi/v3/endpoints/{id}`. These requests share the detection polling rate limit and can increase collection time during backfills. Use `redcanary.detection.sensor_id` to correlate the detection with endpoint telemetry from the sensor vendor.

The field `redcanary.detection.sensor_lookup_status` records the result of each lookup. A successful match returns `found`. A missing endpoint or sensor returns `not_found`. If the request fails, the integration still publishes the detection with status `error`.

Repeat with a second integration policy (different URL + API key) for additional tenants.

### Onboard / configure — EDR telemetry

1. Enable Canary Exporter and generate exporter credentials in the Red Canary portal.
2. Deploy Canary Exporter to write to your S3 bucket.
3. Configure the aws-s3 input with SQS queue URL (recommended) or S3 bucket ARN.
4. Provide AWS credentials or a role ARN as appropriate.

## Troubleshooting

- **No detection documents:** Confirm the API key role can read detections, and test `GET /openapi/v3/detections` with the `X-Api-Key` header manually. The integration stops following `links.next` as soon as a page is empty and follows at most **Max Pages Per Interval** pages per poll.
- **HTTP 403:** Token missing, wrong tenant URL, or insufficient role permissions. Each Red Canary subdomain (`*.my.redcanary.co`) needs a key issued for **that** portal.
- **HTTP 429:** Increase **Interval** or lower **Max Pages Per Interval**. The input already rate-limits near Red Canary's published API limits; a smaller **Batch Size** means more requests per poll, not fewer.
- Enable **Request Tracer** on the detection stream only for short debugging windows.

## Field reference

### EDR telemetry (`edr`)

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| aws.s3.bucket.arn | Amazon Resource Name (ARN) of the source S3 bucket. | keyword |
| aws.s3.bucket.name | Name of the S3 bucket containing the source object. | keyword |
| aws.s3.object.key | Key of the S3 object containing the event. | keyword |
| container.id | Unique container id. | keyword |
| container.image.hash.all | An array of digests of the image the container was built on. Each digest consists of the hash algorithm and value in this format: `algorithm:value`. Algorithm names should align with the field names in the ECS hash field set. | keyword |
| container.image.name | Name of the image the container was built on. | keyword |
| container.image.tag | Container image tags. | keyword |
| container.name | Container name. | keyword |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| destination.domain | The domain name of the destination system. This value may be a host name, a fully qualified domain name, or another host naming format. The value may derive from the original event or be added from enrichment. | keyword |
| destination.ip | IP address of the destination (IPv4 or IPv6). | ip |
| destination.port | Port of the destination. | long |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| file.hash.md5 | MD5 hash. | keyword |
| file.hash.sha256 | SHA256 hash. | keyword |
| file.name | Name of the file including the extension, without the directory. | keyword |
| file.path | Full path to the file, including the file name. It should include the drive letter, when appropriate. | keyword |
| file.path.text | Multi-field of `file.path`. | match_only_text |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| host.os.full | Operating system name, including the version or code name. | keyword |
| host.os.full.text | Multi-field of `host.os.full`. | match_only_text |
| host.os.platform | Operating system platform (such centos, ubuntu, windows). | keyword |
| input.type | Type of filebeat input. | keyword |
| log.offset | Log offset. | long |
| network.direction | Direction of the network traffic. When mapping events from a host-based monitoring context, populate this field from the host's point of view, using the values "ingress" or "egress". When mapping events from a network or perimeter-based monitoring context, populate this field from the point of view of the network perimeter, using the values "inbound", "outbound", "internal" or "external". Note that "internal" is not crossing perimeter boundaries, and is meant to describe communication between two hosts within the perimeter. Note also that "external" is meant to describe traffic between two hosts that are external to the perimeter. This could for example be useful for ISPs or VPN service providers. | keyword |
| network.transport | Same as network.iana_number, but instead using the Keyword name of the transport layer (udp, tcp, ipv6-icmp, etc.) The field value must be normalized to lowercase for querying. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.serial_number | Observer serial number. | keyword |
| observer.type | The type of the observer the data is coming from. There is no predefined list of observer types. Some examples are `forwarder`, `firewall`, `ids`, `ips`, `proxy`, `poller`, `sensor`, `APM server`. | constant_keyword |
| observer.vendor | Vendor name of the observer. | constant_keyword |
| observer.version | Observer version. | keyword |
| orchestrator.namespace | Namespace in which the action is taking place. | keyword |
| orchestrator.resource.id | Unique ID of the resource being acted upon. | keyword |
| orchestrator.resource.name | Name of the resource being acted upon. | keyword |
| orchestrator.resource.type | Type of resource being acted upon. | keyword |
| organization.name | Organization name. | keyword |
| organization.name.text | Multi-field of `organization.name`. | match_only_text |
| process.command_line | Full command line that started the process, including the absolute path to the executable, and all arguments. Some arguments may be filtered to protect sensitive information. | wildcard |
| process.command_line.text | Multi-field of `process.command_line`. | match_only_text |
| process.entity_id | Unique identifier for the process. The implementation of this is specified by the data source, but some examples of what could be used here are a process-generated UUID, Sysmon Process GUIDs, or a hash of some uniquely identifying components of a process. Constructing a globally unique identifier is a common practice to mitigate PID reuse as well as to identify a specific process over time, across multiple monitored hosts. | keyword |
| process.executable | Absolute path to the process executable. | keyword |
| process.executable.text | Multi-field of `process.executable`. | match_only_text |
| process.hash.md5 | MD5 hash. | keyword |
| process.hash.sha1 | SHA1 hash. | keyword |
| process.hash.sha256 | SHA256 hash. | keyword |
| process.name | Process name. Sometimes called program name or similar. | keyword |
| process.name.text | Multi-field of `process.name`. | match_only_text |
| process.parent.command_line | Full command line that started the process, including the absolute path to the executable, and all arguments. Some arguments may be filtered to protect sensitive information. | wildcard |
| process.parent.command_line.text | Multi-field of `process.parent.command_line`. | match_only_text |
| process.parent.entity_id | Unique identifier for the process. The implementation of this is specified by the data source, but some examples of what could be used here are a process-generated UUID, Sysmon Process GUIDs, or a hash of some uniquely identifying components of a process. Constructing a globally unique identifier is a common practice to mitigate PID reuse as well as to identify a specific process over time, across multiple monitored hosts. | keyword |
| process.parent.executable | Absolute path to the process executable. | keyword |
| process.parent.executable.text | Multi-field of `process.parent.executable`. | match_only_text |
| process.parent.hash.md5 | MD5 hash. | keyword |
| process.parent.hash.sha1 | SHA1 hash. | keyword |
| process.parent.hash.sha256 | SHA256 hash. | keyword |
| process.parent.name | Process name. Sometimes called program name or similar. | keyword |
| process.parent.name.text | Multi-field of `process.parent.name`. | match_only_text |
| process.parent.pid | Process id. | long |
| process.parent.start | The time the process started. | date |
| process.pid | Process id. | long |
| process.start | The time the process started. | date |
| process.working_directory | The working directory of the process. | keyword |
| process.working_directory.text | Multi-field of `process.working_directory`. | match_only_text |
| redcanary.edr.cgroups | Linux cgroup paths associated with the process. | keyword |
| redcanary.edr.container_hostname | Hostname observed inside the container runtime. | keyword |
| redcanary.edr.customer_metadata | Customer metadata object when present. | flattened |
| redcanary.edr.engine_type | Red Canary engine type (for example, endpoint). | keyword |
| redcanary.edr.enrichments | Vendor enrichments object when present. | flattened |
| redcanary.edr.exe_file_identity.device_id | Device identifier from file identity metadata. | long |
| redcanary.edr.exe_file_identity.inode | Inode from file identity metadata. | keyword |
| redcanary.edr.exe_file_identity.path | Path from file identity metadata. | keyword |
| redcanary.edr.file.source_name | Original file name before the rename. | keyword |
| redcanary.edr.file.source_path | Original file path before the rename. | keyword |
| redcanary.edr.ingest_ts | Time the Red Canary backend ingested the event. | date |
| redcanary.edr.is_shell_activity | Whether the activity was attributed to shell activity. | boolean |
| redcanary.edr.login_user.domain | Login user domain. | keyword |
| redcanary.edr.login_user.full_name | Login user display name. | keyword |
| redcanary.edr.login_user.id | Login user identifier (UID). | keyword |
| redcanary.edr.login_user.name | Login user short name. | keyword |
| redcanary.edr.network.local_ip_type | Source-reported type of the local IP (for example, ipv4, ipv6). | keyword |
| redcanary.edr.network.remote_ip_type | Source-reported type of the remote IP. | keyword |
| redcanary.edr.network.remote_location | Source-reported remote location code (vendor field may be misspelled upstream). | keyword |
| redcanary.edr.process.image_id | Globally unique process image identifier. | keyword |
| redcanary.edr.process.integrity_level | Windows process integrity level when applicable. | keyword |
| redcanary.edr.process.native_id | Platform-native process identifier string. | keyword |
| redcanary.edr.process.parent.image_id | Globally unique parent process image identifier. | keyword |
| redcanary.edr.process.parent.integrity_level | Windows parent process integrity level when applicable. | keyword |
| redcanary.edr.process.parent.native_id | Parent process native identifier string. | keyword |
| redcanary.edr.process.pe.internal_name | PE internal name when available. | keyword |
| redcanary.edr.process.stdio.stderr | Process standard error path or handle metadata. | keyword |
| redcanary.edr.process.stdio.stdin | Process standard input path or handle metadata. | keyword |
| redcanary.edr.process.stdio.stdout | Process standard output path or handle metadata. | keyword |
| redcanary.edr.schema_version | Red Canary telemetry schema version string. | keyword |
| redcanary.edr.script.content | Script content for script load events. | match_only_text |
| redcanary.edr.sensor_backend_ts | Timestamp when the sensor reported the event to the Red Canary backend. | date |
| redcanary.edr.unmapped | Source fields that are not mapped to ECS or to a dedicated field. | flattened |
| redcanary.edr.user_identity_provider_guid | Identity provider GUID when available. | keyword |
| related.hash | All the hashes seen on your event. Populating this field, then using it to search for hashes can help in situations where you're unsure what the hash algorithm is (and therefore which key name to search). | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| source.domain | The domain name of the source system. This value may be a host name, a fully qualified domain name, or another host naming format. The value may derive from the original event or be added from enrichment. | keyword |
| source.ip | IP address of the source (IPv4 or IPv6). | ip |
| source.port | Port of the source. | long |
| tags | List of keywords used to tag each event. | keyword |
| user.domain | Name of the directory the user is a member of. For example, an LDAP or Active Directory domain name. | keyword |
| user.full_name | User's full name, if available. | keyword |
| user.full_name.text | Multi-field of `user.full_name`. | match_only_text |
| user.id | Unique identifier of the user. | keyword |
| user.name | Short name or login of the user. | keyword |
| user.name.text | Multi-field of `user.name`. | match_only_text |

### Confirmed detections (`detection`)

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| error.code | Error code describing the error. | keyword |
| error.id | Unique identifier for the error. | keyword |
| error.message | Error message. | match_only_text |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.id | Unique ID to describe the event. | keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| input.type | Type of Filebeat input. | keyword |
| message | For log events the message field contains the log message, optimized for viewing in a log viewer. For structured logs without an original message field, other fields can be concatenated to form a human-readable summary of the event. If multiple messages exist, they can be combined into one message. | match_only_text |
| observer.vendor | Vendor name of the observer. | constant_keyword |
| redcanary.detection.classification.subclassification | Sub-classifications of the detection. | keyword |
| redcanary.detection.classification.superclassification | Top-level classification of the detection, for example `Malware` or `Credential Access`. | keyword |
| redcanary.detection.headline | Headline (title) of the detection, prefixed with the detection ID. | keyword |
| redcanary.detection.last_acknowledged_at | Time the detection was last acknowledged. | date |
| redcanary.detection.last_acknowledged_by.attributes.email | Email address of the user. | keyword |
| redcanary.detection.last_acknowledged_by.attributes.id | Identifier of the user. | keyword |
| redcanary.detection.last_acknowledged_by.attributes.name | Name of the user. | keyword |
| redcanary.detection.last_acknowledged_by.attributes.name_and_email | Name and email address of the user. | keyword |
| redcanary.detection.last_acknowledged_by.type | Resource type of the acknowledging user object. | keyword |
| redcanary.detection.last_remediated_status.marked_at | Time the remediation status was recorded. | date |
| redcanary.detection.last_remediated_status.marked_by.attributes.email | Email address of the user. | keyword |
| redcanary.detection.last_remediated_status.marked_by.attributes.id | Identifier of the user. | keyword |
| redcanary.detection.last_remediated_status.marked_by.attributes.name | Name of the user. | keyword |
| redcanary.detection.last_remediated_status.marked_by.attributes.name_and_email | Name and email address of the user. | keyword |
| redcanary.detection.last_remediated_status.marked_by.type | Resource type of the user object. | keyword |
| redcanary.detection.last_remediated_status.reason | Reason given for the remediation status. | keyword |
| redcanary.detection.last_remediated_status.remediation_state | Remediation state, for example `remediated`. | keyword |
| redcanary.detection.links.detectors.href | API URL of the detectors that contributed to the detection. | keyword |
| redcanary.detection.links.self.href | API URL of the detection. | keyword |
| redcanary.detection.portal_host | Configured Red Canary portal host used to distinguish detection IDs across portals. | keyword |
| redcanary.detection.relationships.affected_endpoint.data.id | Red Canary identifier of the affected endpoint. | keyword |
| redcanary.detection.relationships.affected_endpoint.data.type | Resource type of the affected endpoint. | keyword |
| redcanary.detection.relationships.affected_endpoint.links.related | API URL of the affected endpoint. | keyword |
| redcanary.detection.sensor_id | Sensor identifier returned by Red Canary for the affected endpoint. The endpoint security vendor assigns this identifier. | keyword |
| redcanary.detection.sensor_lookup_status | Result of the endpoint sensor lookup (found, not_found, or error). | keyword |
| redcanary.detection.severity | Severity of the detection as reported by Red Canary (`critical`, `high`, `medium`, `low`). | keyword |
| redcanary.detection.type | JSON:API resource type of the object, for example `Detection`. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| tags | List of keywords used to tag each event. | keyword |
| user.name | Short name or login of the user. | keyword |
| user.name.text | Multi-field of `user.name`. | match_only_text |

## Reference

- [Red Canary REST API](https://docs.redcanary.com/docs/red-canary-rest-api)
- [Export data from Red Canary (Canary Exporter)](https://docs.redcanary.com/docs/export-data-from-red-canary)
