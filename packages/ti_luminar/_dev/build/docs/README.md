# Cognyte Luminar Threat Intelligence Integration

## Overview

The Cognyte Luminar Threat Intelligence integration collects threat intelligence from the
[Luminar External Threat Intelligence](https://www.cognyte.com/solutions/external-threat-intelligence/)
TAXII 2.1 server. Luminar publishes intelligence as STIX 2.1 objects, which this integration maps to the
Elastic Common Schema (ECS) so the indicators can be used by Elastic Security indicator match rules and
the Threat Intelligence page, and the threat context can be explored in the bundled dashboards.

### Compatibility

This integration uses the Luminar TAXII 2.1 API (`/externalApi/taxii/`) with OAuth2 client credentials
and the `externalAPI/stix.readonly` scope.

### How it works

Each data stream polls one Luminar TAXII collection using the CEL input. The collection is looked up by
its alias, so no collection ID needs to be configured. Each run requests the objects added since the
previous run (using the `X-TAXII-Date-Added-Last` response header as a cursor) and pages through the
results. The cursor moves only after a run has collected its last page, so a run interrupted part-way
(by an expired page token, an error or an agent restart) starts again from the same point; objects
collected twice keep the same document ID. Every STIX object is ingested as one document.

Relationships are made usable without joins: for each relationship, the agent adds a summary of its
source and target objects (type, name and, for leaked records, the account and incident details) to
`luminar.source_object.*` and `luminar.target_object.*`. Objects that are not in the same page are
fetched with the TAXII `match[id]` filter, 100 at a time (the latest version of each). If that lookup fails (for example because of
rate limiting or a server error), the page is not published: the input reports the error and collects
the same page again on its next run. If the lookup succeeds but some objects are not returned (for
example because they were deleted or are not shared with the account), the page is retried on up to 3
later runs. After that the relationships are published with the summaries that were found and without
`luminar.source_object.*` or `luminar.target_object.*` for the missing endpoints, so collection is
never blocked; later runs do not fill those fields in. In the IOCs data stream, relationships and the software,
identity and location objects they point to are not collected, because each indicator already carries
the associated malware, threat actors and targets in its own properties.

## What data does this integration collect?

| Data stream     | Luminar collection | Content                                                                                                     |
|-----------------|--------------------|-------------------------------------------------------------------------------------------------------------|
| `iocs`          | IOCs               | IP address, URL, domain and file hash indicators with a Luminar score, ASN, country, resolving domains and the associated malware and threat actors. |
| `cyberfeeds`    | Cyber Feeds        | Domain, IP address and file hash indicators, and threat context: reports, threat actors, malware, campaigns, vulnerabilities (CVEs) and the relationships between them. |
| `leakedrecords` | Leaked Records     | Leaked credentials (`user-account`) for your monitored assets, the incidents (leaks, stealer logs) they were found in, and related malware. |

STIX objects are mapped to ECS as follows. All Luminar properties are also kept under `luminar.*`, and
Luminar's custom STIX extension properties are kept under `luminar.extensions.*`.

| STIX type       | ECS fields                                                                                    | `event.category` / `event.type` |
|-----------------|-----------------------------------------------------------------------------------------------|---------------------------------|
| `indicator`     | `threat.indicator.*` (parsed from the STIX pattern), `threat.technique.*`, `threat.tactic.id`, `threat.framework`, `related.*`; `event.risk_score` (Luminar IOC score) | `threat` / `indicator` |
| `threat-actor`  | `threat.group.*`                                                                              | `threat`                        |
| `malware`       | `threat.software.*`                                                                           | `threat`                        |
| `vulnerability` | `vulnerability.*` (including the CVSS base score and severity)                                | `vulnerability` / `info`        |
| `user-account`  | `user.*`, `related.user`                                                                      | `threat`                        |
| `incident`      | `event.risk_score` (Luminar threat score)                                                     | `threat`                        |
| `relationship`  | `luminar.source_object.*`, `luminar.target_object.*`, `luminar.relationship_pattern`; `user.*` for leaked account records | `threat` |
| other objects   | `luminar.*` only                                                                              | `threat`                        |

### Indicator mapping

**Patterns.** Positive equality comparisons in a STIX pattern (`[ipv4-addr:value = '…']`) are mapped to
`threat.indicator.*`: IP addresses, domains, URLs, email addresses, file hashes and names, directories,
Windows registry keys, autonomous systems and X.509 certificate serial numbers. Values are mapped also
when comparisons are joined with `AND`, `OR` or `FOLLOWEDBY`, so analysts can search for them. Negated
and other comparisons (`!=`, `NOT =`, `LIKE`, `MATCHES`, `<`, `>`, `IN`, ...) are not mapped, because
their value is not itself an indicator. A CIDR range, a malformed address, an address written with non-ASCII digits or an IPv4 address with leading zeros is not put in an IP field;
the same holds for IPv4 and IPv6 address objects outside indicators, which are added to `related.ip` only
when their value is a single valid address (otherwise it stays in `luminar.value`). The
full pattern is always kept in `luminar.pattern`. `threat.indicator.type` and `threat.indicator.name` come
from the first comparison that names the indicator, including mutexes, MAC addresses, software, user
accounts and X.509 certificate hashes, which have no dedicated ECS field. Other properties (for example
`process:command_line`) and a file size on its own do not name the indicator.

**Indicator match eligibility.** A generic indicator match rule matches one field at a time, so it cannot
enforce `AND`, `FOLLOWEDBY` or a time window. `luminar.indicator_match_eligible` records whether matching
any one extracted value is equivalent to the whole pattern. It is `true` only when all of these hold:

- The pattern has the shape `[c OR c ...] OR [c ...] ...`, where each `c` is `object:property = 'value'`:
  a positive equality with a quoted value, or a plain number for the numeric properties
  `autonomous-system:number` and `file:size`. A quoted value may use only the STIX escapes `\'` and `\\`.
- Every comparison names a value stored in a dedicated ECS `threat.indicator` field, and the value is
  valid: an IPv4 address in dotted-decimal form without leading zeros (`192.0.2.012` is ambiguous, because
  some parsers read it as octal), an IPv6 address without a zone index such as `%eth0` (an embedded IPv4 part is validated the same way; a leading `::` that stands for a single zero group of an all-hexadecimal address, as in `::2:3:4:5:6:7:8`, is not accepted because the Elasticsearch `ip` field rejects it), a
  well-formed URL (a scheme, no whitespace, a valid host and port), a hexadecimal X.509 serial number.
- All comparisons have the same indicator type (IPv4 and IPv6 addresses count as one type), so a
  type-specific rule (see [Active indicators and indicator matching](#active-indicators-and-indicator-matching))
  can cover every alternative. For example, a URL `OR` a domain is not eligible.

Everything else is `false`: `AND`, `FOLLOWEDBY` and qualifiers (`WITHIN`, `REPEATS`, `START`/`STOP`);
negations and other operators; unsupported properties, or properties without an ECS field; CIDR ranges,
malformed addresses and malformed URLs (also as one of several `OR` alternatives); a file size alone;
mixed indicator types; structurally malformed patterns (missing or extra brackets, an incomplete `OR`, a
missing operator or value, tokens after the last bracket, a plain number compared with a text property, an
escape other than `\'` and `\\`, which is kept as written); empty patterns and patterns that are not STIX.
The check is deliberately conservative and is not a full STIX parser: parentheses around observations and
lower-case keywords are valid STIX but are not eligible. Email addresses, domains and hashes are not
validated beyond the pattern shape.

Ineligible indicators keep their extracted values (also malformed URLs and addresses that cannot go into
an IP field, which stay in `threat.indicator.name` and `luminar.pattern`) and stay in the active inventory
and the dashboards. They only need more than a generic indicator match rule, for example an EQL sequence
rule. In the Luminar data reviewed for this release, every indicator was a single comparison with a valid
value, and so eligible.

**URLs.** A single URL is split into `threat.indicator.url.*` (`full`, `original`, `scheme`, `domain`,
`port`, `path`, `query`, `fragment`, `username`, `password`). As ECS requires, `url.domain` keeps the
square brackets of an IPv6 literal (`[2001:db8::1]`). The URL host is added to `related.ip`, as a bare
address without brackets, or to `related.hosts` for a host name. An IP address in a URL does not set
`threat.indicator.ip`: the indicator is the URL. For an indicator with several URLs (`OR` alternatives),
every URL is kept in `url.original`, and the well-formed ones in `url.full` and the `related.*` fields.
The other URL parts are not set, so that parts of different URLs are not mixed. A malformed URL is kept in
`url.original` (and, if it is the only one, in `url.full`) without being split, and its host is not added
to `related.*`. A URL `OR`'ed with a domain (an ineligible, mixed-type pattern) is not split either:
`url.domain` keeps the domains of the domain comparisons, and the URL is kept in `url.original` and
`url.full`.

**Windows registry keys.** STIX registry keys include the hive. It is mapped to ECS as
`threat.indicator.registry.hive` (abbreviated: `HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC`; full and abbreviated
names are recognized in any case), `registry.key` (the key without the hive) and `registry.path` (the
abbreviated hive and the key). A key with an unrecognized hive is kept whole in `registry.path` only. For
several keys (`OR`), only `registry.path` is set. `threat.indicator.name` keeps the key as Luminar sent it.
No registry value name is set, because STIX key indicators do not provide one.

**X.509 certificates.** A certificate serial number is stored in `threat.indicator.x509.serial_number` in
the ECS format (hexadecimal, no colons, upper case). `threat.indicator.name` keeps it as Luminar sent it.

**Identifiers.** `threat.indicator.id` holds the STIX indicator ID (`indicator--…`), which every version
of an indicator shares. `event.id` and `luminar.id` hold the same value for every STIX object.

**Timestamps.** Luminar does not report sightings, so `threat.indicator.first_seen` and `last_seen` are
approximations, not observed sightings:

| ECS field                         | Source                                 | Meaning                                                    |
|-----------------------------------|----------------------------------------|------------------------------------------------------------|
| `threat.indicator.first_seen`     | `valid_from`                           | When Luminar first reported the indicator (in Luminar data `valid_from` equals `created`). |
| `threat.indicator.last_seen`      | `luminar.extensions.collection_date`   | When Luminar collected the indicator. IOCs only; unset when Luminar sends no collection date, as for Cyber Feeds indicators. |
| `threat.indicator.modified_at`    | `modified`                             | When Luminar last changed the indicator. A change is not a sighting, so it never sets `last_seen`. |
| `@timestamp`                      | `modified` (or `created`)              | The version of the object.                                 |

The original `created`, `modified`, `valid_from`, `valid_until` and `collection_date` values are kept
under `luminar.*`.

**Risk score and confidence.** `event.risk_score` holds the Luminar IOC score
(`luminar.extensions.score`, 10 to 100 in Luminar data) as Luminar sends it. It is not normalized
(`event.risk_score_norm` is not set), because Luminar does not document its scale. A numeric string is
converted to a number; a non-numeric score is dropped (it stays in `event.original` when the original
event is preserved). The STIX confidence is mapped separately to `threat.indicator.confidence` (`None`,
`Low`, `Medium`, `High`). For leaked-records incidents, `event.risk_score` holds the Luminar threat score.

`luminar.extensions.score` is mapped as `long`, and `event.risk_score` as `float`. In the Luminar data
reviewed for this release every score was an integer. A decimal score keeps its value in
`event.risk_score` (float precision, so `52.4` aggregates as `52.400001`) and in `event.original`, but
`luminar.extensions.score` holds only its integer part: `52.5` is searched, sorted and aggregated as `52`.
On Elasticsearch 9.x the Luminar data streams and destination indices use the `logsdb` index mode by
default, whose synthetic `_source` is rebuilt from the indexed values, so the stored document also shows
`52`. Use `event.risk_score` when decimals matter; the dashboards use `luminar.extensions.score`. The vendor
field stays `long` because changing the type of a field in existing destination indices causes mapping
conflicts; such a change would need its own upgrade plan.

**MITRE ATT&CK.** IDs from `mitre-attack` external references are mapped to `threat.technique.id`
(`T1059`), `threat.technique.subtechnique.id` (`T1059.001`, with its parent technique also in
`threat.technique.id`) and `threat.tactic.id` (`TA0002`), and `threat.framework` is set to
`MITRE ATT&CK`. Other ATT&CK IDs (groups, software) are left in `luminar.external_references`. No technique
or tactic names are added.

**Sensitive URL parts.** URL indicators can contain credentials (`https://user:password@host/`) or tokens
in the query string. They are kept as Luminar sends them, in `url.original`, `url.full` and
`luminar.pattern`, and split into `url.username`, `url.password` and `url.query`, because rewriting them
would break exact matching. None of the Luminar URL indicators reviewed for this release contained
credentials or query strings. If your Luminar feeds can contain them, restrict access to the Luminar
indices accordingly.

### Leaked credentials

By default, the leaked password of each `user-account` is replaced with `REDACTED` on the Elastic Agent
before it is sent to Elasticsearch. Disable **Redact Leaked Credentials** only if you need the password
itself and your access controls allow it. Only an explicit `false` turns redaction off: a policy that
does not set the option (for example one created through the API) keeps it on.

Redaction happens after the agent receives the API response. Do not enable request tracing on the Leaked
Records data stream unless necessary: the trace files on the agent host contain the raw responses,
including the leaked passwords.

### Expiration of Indicators of Compromise (IOCs) and leaked records

Indicators expire at their STIX `valid_until` time. Indicators without `valid_until` (for example those
in Cyber Feeds) expire after the **IOC Expiration Duration** setting, counted from their `valid_from` time.
Relationships to an indicator expire together with that indicator.

Leaked records (accounts, incidents, malware and their relationships) expire after the **Leaked Record
Retention** setting (365 days by default), counted from the date Luminar collected them, their creation
date, or, for accounts and other observables that carry no date, the time the agent collected them. The
expiration date of every object is stored in `luminar.ioc_expiration_date`.

An [Elastic Transform](https://www.elastic.co/guide/en/elasticsearch/reference/current/transforms.html) is
created for each data stream. It keeps the latest version of every STIX object (by STIX `id`) in each
namespace in a destination index and removes expired objects from it. Integration policies that write to
different namespaces (for example one per Luminar tenant) keep separate copies of an object; policies
that share a namespace share one copy, the most recently modified. Threat context in the IOCs and Cyber Feeds data
streams, such as reports and threat actors, does not expire. The destination indices are aliased as follows:

| Source data stream                | Destination index pattern                   | Destination alias                       |
|-----------------------------------|---------------------------------------------|-----------------------------------------|
| `logs-ti_luminar.iocs-*`          | `logs-ti_luminar_latest.dest_iocs-*`        | `logs-ti_luminar_latest.iocs`           |
| `logs-ti_luminar.cyberfeeds-*`    | `logs-ti_luminar_latest.dest_cyberfeeds-*`  | `logs-ti_luminar_latest.cyberfeeds`     |
| `logs-ti_luminar.leakedrecords-*` | `logs-ti_luminar_latest.dest_leakedrecords-*` | `logs-ti_luminar_latest.leakedrecords` |

Use the destination aliases in indicator match rules and to search the current intelligence. The source
data streams keep the history of changes; an ILM policy rolls them over daily and deletes each backing
index 5 days after rollover, so source documents are kept for 5 to 6 days.

The transform removes expired objects when it runs a checkpoint, not at the expiration time itself. A
checkpoint runs only after new documents arrive in the source data stream, at the earliest about two
minutes after they are ingested (the transform's sync delay). While the integration keeps receiving data,
an expired object is therefore removed within a few minutes of the next collection after it expires. If
a data stream receives no new data (for example because its policy is disabled or the collection has no
new objects), expired objects stay in the destination index until new data arrives. Searches,
dashboards and indicator match rules should therefore also filter on the expiration date; see
[Active indicators and indicator matching](#active-indicators-and-indicator-matching).

#### Active indicators and indicator matching

Three sets of indicators are distinct:

1. **All collected intelligence:** every object in the destination aliases, including revoked, expired
   (until the next checkpoint) and future-dated indicators.
2. **Active indicators:** valid now, not expired and not revoked. The dashboards count these with
   ```
   luminar.type:indicator and not luminar.valid_from > now and not luminar.ioc_expiration_date <= now
   and not luminar.revoked:true
   ```
   Indicators without `valid_from`, an expiration date or `revoked` are kept, as the transform keeps them.
   Every dashboard panel, whatever the object type, also leaves out objects whose expiration date has
   passed (`not luminar.ioc_expiration_date <= now`). Dashboard counts also depend on the selected time range: they cover objects last updated (`@timestamp`)
   within it, the last 90 days by default.
3. **Indicators eligible for generic indicator match rules:** active indicators whose pattern a
   single-field match can evaluate (`luminar.indicator_match_eligible`, see
   [Indicator mapping](#indicator-mapping)).

A revoked version of an indicator replaces the earlier version in the destination index (the transform
keeps the most recently modified version of each object), so it leaves the active set as soon as the
transform processes it.

For an Elastic Security indicator match rule on Luminar indicators (the integration does not install
rules; you create and configure them):

- **Indicator index patterns:** the destination aliases, `logs-ti_luminar_latest.iocs` and
  `logs-ti_luminar_latest.cyberfeeds`. Do not use the source data streams (`logs-ti_luminar.*`): they hold
  every version of an object for 5 to 6 days, including expired ones.
- **Indicator index query:** replace the rule's default query, which limits indicators by `@timestamp`:
  here `@timestamp` is when Luminar last modified the indicator, so the default would drop indicators
  that are still valid but were not modified recently. Use one of:
  - Backward-compatible, for deployments that already hold indicators ingested before
    `luminar.indicator_match_eligible` existed. It keeps those indicators, which have no eligibility
    value, and excludes only indicators evaluated as ineligible:
    ```
    luminar.type:indicator and not luminar.valid_from > now and not luminar.ioc_expiration_date <= now
    and not luminar.revoked:true and not luminar.indicator_match_eligible:false
    ```
  - Strict, for new deployments. It matches only indicators explicitly evaluated as eligible, so
    indicators ingested by earlier versions are left out until Luminar publishes a new version of them:
    ```
    luminar.type:indicator and not luminar.valid_from > now and not luminar.ioc_expiration_date <= now
    and not luminar.revoked:true and luminar.indicator_match_eligible:true
    ```
- **One rule per indicator type.** A URL indicator also fills `threat.indicator.url.domain` with the URL
  host, so a generic mapping of `destination.domain` to `threat.indicator.url.domain` would treat the host
  of every malicious URL as a malicious domain and alert on any traffic to it, although only a specific
  URL is malicious. Add the indicator type to each rule's indicator index query (after one of the queries
  above) and map only that type's fields:

  | Rule   | Add to the indicator index query                              | Indicator mapping (examples)                                                         |
  |--------|---------------------------------------------------------------|--------------------------------------------------------------------------------------|
  | IP     | `and threat.indicator.type:("ipv4-addr" or "ipv6-addr")`      | `source.ip`, `destination.ip` to `threat.indicator.ip`                               |
  | Domain | `and threat.indicator.type:"domain-name"`                     | `dns.question.name`, `destination.domain`, `url.domain` to `threat.indicator.url.domain` |
  | URL    | `and threat.indicator.type:"url"`                             | `url.full` to `threat.indicator.url.full`                                            |
  | File   | `and threat.indicator.type:"file"`                            | `file.hash.sha256` to `threat.indicator.file.hash.sha256` (likewise MD5, SHA-1)      |

  An IP address in a URL is in `related.ip` (for hunting), not in `threat.indicator.ip`, so the IP rule
  does not treat URL hosts as malicious addresses either. `threat.indicator.type` comes from the first
  comparison of a pattern. That is why eligible patterns have a single type: with mixed types (a URL `OR`
  a domain), a type-specific rule would see only some of the alternatives, and the extra values would be
  matched under the wrong type. Mixed-type patterns are ineligible; indicators ingested before
  `luminar.indicator_match_eligible` existed have no such check, so the backward-compatible query can
  still return them.

#### Existing records and upgrades

- Changes to the field mapping apply only to documents ingested after an upgrade. Existing documents are
  not rewritten. A document in a destination index keeps its earlier field values until Luminar publishes a
  new version of the object or the object expires and is removed. The 5-day source retention does not
  remove them: it applies to the source data streams only, and threat context that does not expire
  (reports, threat actors, malware) can keep its earlier field values indefinitely. Documents ingested by
  versions before this one have no `threat.indicator.id`, `luminar.indicator_match_eligible`,
  `event.risk_score` (IOCs) or `threat.framework`. Their IPv6 URL domains have no brackets, and their
  `related.hosts` can hold IPv6 addresses instead of `related.ip`. Their registry keys are in
  `threat.indicator.registry.key` with the hive. Their `last_seen` can be the modification time.
  Queries on the new fields therefore return only newly ingested indicators until the older ones are
  replaced or expire.

- Expiration is computed when a document is ingested. Changing the **IOC Expiration Duration** or
  **Leaked Record Retention** setting applies to objects collected afterwards; objects already in a
  destination index keep the expiration date they were stored with until Luminar publishes a new version
  of them.
- Collecting the same object version again does not replace it (each version is stored once), so
  objects stored without `luminar.ioc_expiration_date` are not fixed by collecting them again. Objects
  without an expiration date are never removed by the transform. This applies to leaked records
  ingested by a pre-release build of this integration, which had no Leaked Record Retention. To find
  them, search the destination alias for documents without `luminar.ioc_expiration_date`, for example
  `FROM logs-ti_luminar_latest.leakedrecords | WHERE luminar.ioc_expiration_date IS NULL | STATS COUNT(*)`;
  delete them with a delete-by-query on the same condition, or let them be replaced by the next version
  Luminar publishes.
- A leaked record whose collection date is older than the Leaked Record Retention is already expired
  when it is ingested. The transform copies it to the destination index and removes it again at its next
  checkpoint, so it can be visible there for a few minutes. It stays in the source data stream for 5 to
  6 days.
- Upgrading the integration keeps the destination indices and their data, as long as the new version
  does not change the transform version (`fleet_transform_version`). **Reinstall assets** in Kibana, and
  installing a package by uploading it, delete the destination indices and rebuild them from the source
  data streams. Because those keep only 5 to 6 days of data and Luminar sends each object version once,
  the rebuilt destination indices contain only the objects collected in the last 5 to 6 days. See
  [Recovering after Reinstall assets](#recovering-after-reinstall-assets).
- Upgrading from a pre-release build that used other transform names (`latest_ioc`, `latest_cyberfeed`,
  `latest_leaked`) leaves those transforms and their destination indices (`logs-ti_luminar_latest.iocs-1`,
  `logs-ti_luminar_latest.cyberfeeds-1`, `logs-ti_luminar_latest.leakedrecords-1`) in place, and the
  dashboards count those objects twice. Pre-release builds also kept one copy of each object across all
  namespaces. Uninstall the pre-release build before installing this version, or stop and delete those
  transforms and indices after upgrading.

#### Recovering after Reinstall assets

There are two ways to bring back the objects that a forced reinstall removed from the destination
indices. Prepare for the first before you need it.

**From a snapshot (recommended).** Take regular snapshots of the destination indices, for example with a
snapshot lifecycle (SLM) policy for `logs-ti_luminar_latest.dest_*`, and one right before any reinstall.
After the reinstall, restore the snapshot under other names and copy in only the objects the rebuilt
indices do not have, so the newer versions rebuilt from the source data streams are kept. The transforms
keep running. For each data stream (`iocs`, `cyberfeeds`, `leakedrecords`):

```
POST _snapshot/<repository>/<snapshot>/_restore
{
  "indices": "logs-ti_luminar_latest.dest_iocs-1",
  "include_aliases": false,
  "include_global_state": false,
  "rename_pattern": "logs-ti_luminar_latest.dest_(.+)",
  "rename_replacement": "restored-luminar-$1"
}

POST _reindex
{
  "conflicts": "proceed",
  "source": { "index": "restored-luminar-iocs-1" },
  "dest": { "index": "logs-ti_luminar_latest.dest_iocs-1", "op_type": "create" }
}

DELETE restored-luminar-iocs-1
```

Restored objects that have expired since the snapshot are removed at the transform's next checkpoint. An
object that changed after the snapshot, and whose newer version had already left the source data stream
before the reinstall, comes back in its older version until Luminar publishes it again. Do not restore
the snapshot over the rebuilt indices and do not reset the transforms: a transform reset deletes its
destination index and rebuilds it from the source data streams only, and a restore over the rebuilt
indices replaces versions newer than the snapshot.

**By collecting again from Luminar.** A new integration policy starts collecting from its **Initial
Interval** (an existing policy continues from where it stopped):

- Use the same namespace as before. The destination indices keep one copy of each object per namespace,
  so collecting into the same namespace replaces the missing objects; a different namespace adds a second
  copy of every object, and the dashboards count both.
- Set the **Initial Interval** to cover the history you need, in hours: for example `2160h` (90 days) to
  cover an **IOC Expiration Duration** of 90 days, or `8760h` (365 days) for the default **Leaked Record
  Retention**. Objects older than their expiration are removed again at the next checkpoint, so a longer
  interval only costs collection time and storage in the source data streams.
- Remove the old policy for that data stream, or disable the data stream in it, so that only one policy
  collects into the namespace. Objects that both collected are stored once.
- Luminar returns objects only as far back as it keeps them for your subscription; ask Cognyte how much
  history your collections hold. Objects that Luminar no longer serves can only be restored from a
  snapshot.

## What do I need to use this integration?

- A Luminar subscription with API access, and the following values from Cognyte: the Luminar API URL,
  your account ID, and an API client ID and client secret with the `externalAPI/stix.readonly` scope.
- Network access from the Elastic Agent to the Luminar API URL. The Luminar API may only accept requests
  from allowlisted IP addresses; contact Cognyte support to allowlist the agent's egress address.

## How do I deploy this integration?

1. In Kibana, go to **Management > Integrations**.
2. Search for **Cognyte Luminar Threat Intelligence** and select it.
3. Click **Add Cognyte Luminar Threat Intelligence**.
4. Enter the URL, Account ID, Client ID and Client Secret.
5. Enable the data streams for the Luminar collections your subscription includes, and adjust the
   interval, initial interval, IOC expiration duration and leaked record retention if needed. The page
   size can be at most 1000 objects; larger values are treated as 1000.
6. Save the integration.

### Validation

Open the **[Luminar] Overview** dashboard. Data should appear after the first run of each data stream. You
can also open the Threat Intelligence page in Elastic Security to see the Luminar indicators.

## Troubleshooting

- If no data appears, check the Elastic Agent logs for errors from the CEL input. A
  `collection ... was not found` error means the API client cannot read that collection; disable that
  data stream or ask Cognyte to grant access.
- Documents that fail to parse are indexed with `event.kind: pipeline_error` and `error.message` set.
  They are not copied to the latest indices.
- An error mentioning `unresolved relationship endpoints` means some relationship endpoints were not
  returned; the page is retried on up to 3 later runs and then published without those summaries. Its
  code is `404` (with the response quoted) when the server answered that none of a batch's objects
  exist, or `200` when a successful response left some out.
- An error mentioning `relationship endpoint lookup` means the agent could not fetch the objects a page's
  relationships refer to. The page is collected again on the next run; persistent errors usually mean
  rate limiting or a Luminar service problem. `has more pages` in that error means the server returned
  fewer objects per page than requested; report it to Cognyte.
- If the first run of a data stream fails, later runs start from the same point (the initial interval
  measured from the first attempt), so no data is skipped while the error is being fixed.
- If an object does not appear in a latest index, check `luminar.ioc_expiration_date`; expired objects
  are removed. An expired object that is still there is removed at the transform's next checkpoint, which
  runs after new data arrives.

## Reference

### IOCs

{{fields "iocs"}}

{{event "iocs"}}

### Cyber Feeds

{{fields "cyberfeeds"}}

{{event "cyberfeeds"}}

### Leaked Records

{{fields "leakedrecords"}}

{{event "leakedrecords"}}
