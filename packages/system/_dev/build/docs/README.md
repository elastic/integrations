# System Integration

The System integration allows you to monitor servers, personal computers, and more.

Use the System integration to collect metrics and logs from your machines.
Then visualize that data in Kibana, create alerts to notify you if something goes wrong,
and reference data when troubleshooting an issue.

For example, if you wanted to be notified when less than 10% of the disk space is still available, you
could install the System integration to send file system metrics to Elastic.
Then, you could view real-time updates to disk space used on your system in Kibana's _[Metrics System] Overview_ dashboard.
You could also set up a new rule in the Elastic Observability Metrics app to alert you when the percent free is
less than 10% of the total disk space.

## Choosing the right integration for Windows event logs

If you're collecting Windows event logs, note that there are three related integrations:

- **System integration** (this integration): Collects logs from the Windows `Application`, `System`, and `Security` channels with specialized ingest pipelines optimized for observability use cases.
- **[Windows integration](https://www.elastic.co/docs/reference/integrations/windows)**: Collects logs from Windows-specific channels like PowerShell, Sysmon, Windows Defender, and AppLocker with specialized security-focused ingest pipelines. Use this for security monitoring and advanced Windows telemetry.
- **[Custom Windows event log package](https://www.elastic.co/docs/reference/integrations/winlog)**: Collects logs from any user-defined Windows event log channel. Use this when you need to collect from channels not covered by the System or Windows integrations. Note that this integration does not include specialized ingest pipelines—you'll need to create custom pipelines if additional processing is required.

### AD FS security audits

The `system.security` data stream extracts AD FS Security audit XML for event IDs
**1200-1210**. Per the [Microsoft AD FS event reference](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging#types-of-events),
1200/1201 are token issuance success/failure, 1202/1203 are credential validation
success/failure, 1204/1205 are password change request success/failure, and
1206/1207 are sign-out success/failure. Event 1210 is an extranet smart lockout
([Microsoft documentation](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/operations/configure-ad-fs-extranet-smart-lockout-protection#ad-fs-extranet-smart-lockout-events)).
Microsoft does not assign 1208 and 1209 meanings in those references, so the
integration extracts available XML fields without inventing `event.action` or
changing the event classification for those two IDs.
Enable the AD FS service's Security audit logging and the Windows `Application Generated`
audit subcategory to collect these events. The `AD FS/Admin` channel is separate and
is not covered by `system.security`.

The integration decodes the audit XML on the agent and populates `user.name`,
`user.domain`, `source.ip`, `related.user`, `event.action`, and `winlog.adfs.*`
without removing the original XML in `winlog.event_data.param2`. `winlog.user`
identifies the account that emits the audit, often the AD FS service account;
`user.name` identifies the user in the audited request, when available. Password
change requests use `event.category: iam`, sign-outs use `event.type: end`. A UPN
(`user@domain`) or down-level logon name (`DOMAIN\user`) is split into
`user.name` and `user.domain`. `winlog.adfs.user_id` retains the original value.

The `IpAddress` audit field can contain multiple comma-separated IPs, listed in
the order x-ms-forwarded-client-ip, x-forwarded-for, x-ms-proxy-client-ip. The
first candidate is AD FS's best attempt at the client address and is used as
`source.ip` when it is a valid address. Every valid address is added to
`related.ip`, and the unmodified value is stored in `winlog.adfs.ip_address`. Proxies can affect the reported IP. Use
`winlog.adfs.activity_id` to investigate related events, but do not count
different event IDs (for example 1201 and 1203) as separate sign-in attempts.
For requests relayed by an AD FS proxy (Web Application Proxy), the request
component also provides `winlog.adfs.forwarded_ip_address`,
`winlog.adfs.proxy_server` (the proxy that relayed the request),
`winlog.adfs.proxy_ip_address` and `winlog.adfs.network_ip_address`. Valid
addresses from these fields are added to `related.ip`, but `source.ip` is always
taken from `IpAddress`. `winlog.adfs.server` holds the request component's
`Server` value: the AD FS issuer for token and credential audits, and the domain
controller that processed the request for password changes.

AD FS event 1210 requires extranet smart lockout and traffic through an AD FS
proxy; an intranet password failure alone does not produce it. AD FS writes
1210 for each request rejected while the account is locked out, not once per
lockout. Its lockout component is mapped to
`winlog.adfs.current_bad_password_count`, `winlog.adfs.config_bad_password_count`
(the configured threshold), `winlog.adfs.lockout_window` and
`winlog.adfs.last_bad_attempt`. `last_bad_attempt` is kept as written by AD FS
because its format follows the AD FS server culture. `event.type`
for 1210 is `info`, as AD FS log-only mode does not necessarily block the user.

AD FS does not record the user in password change (1204/1205) and sign-out (1206)
audits, so `user.name` is not set for these events. For 1206,
`winlog.adfs.signed_in_relying_parties` lists the relying parties of the session.

For application-local MFA, `winlog.adfs.mfa_performed` remains `false` even if
the application validates a second factor after AD FS has issued a token.
The Custom Windows event log integration does not apply this specialized
System pipeline to its own data streams.
  
## Data streams

The System integration collects two types of data: logs and metrics.

**Logs** help you keep a record of events that happen on your machine.
Log data streams collected by the System integration include application, system, and security events on
machines running Windows and auth and syslog events on machines running macOS or Linux.
See more details in the [Logs reference](#logs-reference).

**Metrics** give you insight into the state of the machine.
Metric data streams collected by the System integration include CPU usage, load statistics, memory usage,
information on network behavior, and more.
See more details in the [Metrics reference](#metrics-reference).

You can enable and disable individual data streams. If _all_ data streams are disabled and the System integration
is still enabled, Fleet uses the default data streams.

## Requirements

You need Elasticsearch for storing and searching your data and Kibana for visualizing and managing it.
You can use our hosted Elasticsearch Service on Elastic Cloud, which is recommended, or self-manage the Elastic Stack on your own hardware.

Each data stream collects different kinds of metric data, which may require dedicated permissions
to be fetched and which may vary across operating systems.
Details on the permissions needed for each data stream are available in the [Metrics reference](#metrics-reference).

To read Journald logs from within a container, you need to use a
Docker image variant that contains `journalctl` binary. The variant
supporting Journald is `elastic-agent-complete`.

Journal files can have breaking changes making it
impossible to read files generated by a newer versions of
Journald. Ensure the journal files you are reading were generated by
a version equal to or older than the `journalctl` shipped with the Docker
image.

To check the version of `journalctl` shipped with an Elastic-Agent
Docker image, run the following command:
```
docker run --rm -it --entrypoint journalctl docker.elastic.co/elastic-agent/elastic-agent-complete:<VERSION>  --version
```

## Setup

For step-by-step instructions on how to set up an integration, see the
{{ url "getting-started-observability" "Getting started" }} guide.

## Troubleshooting

Note that certain data streams may access `/proc` to gather process information,
and the resulting `ptrace_may_access()` call by the kernel to check for
permissions can be blocked by
[AppArmor and other LSM software](https://gitlab.com/apparmor/apparmor/wikis/TechnicalDoc_Proc_and_ptrace), even though the System module doesn't use `ptrace` directly.

In addition, when running inside a container the proc filesystem directory of the host
should be set using `system.hostfs` setting to `/hostfs`.

### Windows Event ID clause limit

If you specify more than 22 query conditions (event IDs or event ID ranges), some
versions of Windows will prevent the integration from reading the event log due to
limits in the query system. If this occurs, a similar warning as shown below:

```
The specified query is invalid.
```

In some cases, the limit may be lower than 22 conditions. For instance, using a
mixture of ranges and single event IDs, along with an additional parameter such
as `ignore older`, results in a limit of 21 conditions.

If you have more than 22 conditions, you can work around this Windows limitation
by using a drop_event processor to do the filtering after filebeat has received
the events from Windows. The filter shown below is equivalent to
`event_id: 903, 1024, 2000-2004, 4624` but can be expanded beyond 22 event IDs.

```yaml
- drop_event.when.not.or:
  - equals.winlog.event_id: "903"
  - equals.winlog.event_id: "1024"
  - equals.winlog.event_id: "4624"
  - range:
      winlog.event_id.gte: 2000
      winlog.event_id.lte: 2004
```

### New users panels are empty after upgrading

Starting with version 2.24.0, the New users panels in the **[Logs System] New users and groups**
dashboard read the created account from the ECS fields `user.target.name` and `user.target.id`.
The integration populates these fields for `useradd` events starting with version 2.22.0. Events
ingested by earlier versions only store the created account in `user.name` and `user.id`, so the
New users panels don't show them. If the selected time range contains only events from before the
upgrade, the panels are empty.

To include the older events, copy the account from `user.name` and `user.id` into
`user.target.name` and `user.target.id`. Backing indices created before the upgrade might not map
the `user.target.*` fields. To make sure the backfilled values are mapped as `keyword` and the
panels can aggregate on them, first add the mapping to all backing indices of the `system.auth`
data stream:

```json
PUT logs-system.auth-*/_mapping
{
  "properties": {
    "user": {
      "properties": {
        "target": {
          "properties": {
            "id": { "type": "keyword", "ignore_above": 1024 },
            "name": {
              "type": "keyword",
              "ignore_above": 1024,
              "fields": { "text": { "type": "match_only_text" } }
            }
          }
        }
      }
    }
  }
}
```

Then run an update by query request. The request targets the `system.auth` data stream in every
namespace and only changes `useradd` events that don't have `user.target.name` set:

```json
POST logs-system.auth-*/_update_by_query?conflicts=proceed
{
  "query": {
    "bool": {
      "filter": [
        { "exists": { "field": "system.auth.useradd.home" } },
        { "exists": { "field": "user.name" } }
      ],
      "must_not": [
        { "exists": { "field": "user.target.name" } }
      ]
    }
  },
  "script": {
    "source": "if (ctx._source.user.target == null) { ctx._source.user.target = new HashMap(); } ctx._source.user.target.name = ctx._source.user.name; if (ctx._source.user.id != null) { ctx._source.user.target.id = ctx._source.user.id; }"
  }
}
```

The update rewrites every matching document. Read-only backing indices, such as searchable
snapshot indices in the cold or frozen tier, can't be updated, and the mapping request fails if a
backing index already maps `user.target.name` with a different type. In both cases, replace
`logs-system.auth-*` in the two requests with an explicit list of the writable backing indices
that need the backfill. Use `GET _data_stream/logs-system.auth-*` to list the backing indices of
each data stream. As an alternative, narrow the dashboard time range to events ingested after the
upgrade to version 2.22.0.

## Logs reference

### Application

The Windows `application` data stream provides events from the Windows
`Application` event log.

#### Supported operating systems

- Windows

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "application"}}

### System

The Windows `system` data stream provides events from the Windows `System`
event log.

#### Supported operating systems

- Windows

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "system"}}


### Security

The Windows `security` data stream provides events from the Windows
`Security` event log.

#### Supported operating systems

- Windows

{{event "security"}}

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "security"}}

### Auth

The `auth` data stream provides auth logs. It can collect logs
from traditional log files (e.g: `/var/log/syslog*`) or from
journald. Both inputs can be enabled at the same time and
[Conditions](https://www.elastic.co/guide/en/fleet/current/dynamic-input-configuration.html#conditions)
can be used to select in which OSes/hosts that input should run.

#### Supported operating systems

- macOS prior to 10.8
- Linux

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "auth"}}

### syslog

The `syslog` data stream provides system logs. It can collect logs
from traditional log files (e.g: `/var/log/syslog*`) or from
journald. Both inputs can be enabled at the same time and
[Conditions](https://www.elastic.co/guide/en/fleet/current/dynamic-input-configuration.html#conditions)
can be used to select in which OSes/hosts that input should run.

#### Supported operating systems

- macOS
- Linux

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "syslog"}}

## Metrics reference

### Core

The System `core` data stream provides usage statistics for each CPU core.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- OpenBSD
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "core"}}

### CPU

The System `cpu` data stream provides CPU statistics.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- OpenBSD
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "cpu"}}

### Disk IO

The System `diskio` data stream provides disk IO metrics collected from the
operating system. One event is created for each disk mounted on the system.

> Note: For retrieving Linux-specific disk I/O metrics, use the [Linux](https://docs.elastic.co/integrations/linux) integration.

#### Supported operating systems

- Linux
- macOS (requires 10.10+)
- Windows
- FreeBSD (amd64)

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "diskio"}}

### Filesystem

The System `filesystem` data stream provides file system statistics. For each file
system, one document is provided.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- OpenBSD
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "filesystem"}}

### Fsstat

The System `fsstat` data stream provides overall file system statistics.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- OpenBSD
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "fsstat"}}

### Load

The System `load` data stream provides load statistics.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- OpenBSD

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "load"}}

### Memory

The System `memory` data stream provides memory statistics.
> Note: For retrieving Linux-specific memory metrics, use the [Linux](https://docs.elastic.co/integrations/linux) integration.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- OpenBSD
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "memory"}}

### Network

The System `network` data stream provides network IO metrics collected from the
operating system. One event is created for each network interface.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "network"}}

### NTP

The System `ntp` data stream provides Network Time Protocol metrics (offsets) collected from the
NTP servers. One event is created for NTP server.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- OpenBSD
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "ntp"}}

{{event "ntp"}}

### Process

The System `process` data stream provides process statistics. One document is
provided for each process. 
Refer to the [Configuration](beats://reference/metricbeat/metricbeat-metricset-system-process.md##_configuration_12) section for more details on how to change the process configuration.

> Note: On macOS, `system.process.memory.rss.bytes` can differ a lot from the memory that `top` and Activity Monitor show. To match the MEM column of `top` and the Memory column of Activity Monitor, use `system.process.memory.footprint`. Elastic Agent 9.6.0 and later send this field.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- Windows

#### Permissions

Process execution data should be available for an authorized user.
If running as less privileged user, it may not be able to read process data belonging to other users.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "process"}}

### Process summary

The `process_summary` data stream collects high level statistics about the running
processes.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- Windows

#### Permissions

General process summary data should be available without elevated permissions.
If the process data belongs to the other users, it will be counted as unknown value.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "process_summary"}}

### Socket summary

The System `socket_summary` data stream provides the summary of open network
sockets in the host system.

It collects a summary of metrics with the count of existing TCP and UDP
connections and the count of listening ports.

#### Supported operating systems

- FreeBSD
- Linux
- macOS
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "socket_summary"}}

### Uptime

The System `uptime` data stream provides the uptime of the host operating system.

#### Supported operating systems

- Linux
- macOS
- OpenBSD
- FreeBSD
- Windows

#### Permissions

This data should be available without elevated permissions.

**ECS Field Reference**

Please refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "uptime"}}

## Alerting Rule Template
{{alertRuleTemplates}}

For AD FS audit fields and event IDs, see [AD FS security audits](#ad-fs-security-audits).
