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

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. Time the STIX object was last modified, or collected for observables without a modified time. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| error.message | Error message. | match_only_text |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.id | Unique ID to describe the event. | keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.risk_score | Risk score or priority of the event (e.g. security solutions). Use your system's original value here. | float |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| input.type | Input type. | keyword |
| labels.is_ioc_transform_source | Indicates whether an IOC is in the raw source data stream, or the in latest destination index. | constant_keyword |
| luminar.aliases | Alternative names of a malware, threat actor or campaign. | keyword |
| luminar.capabilities | Capabilities of the malware. | keyword |
| luminar.confidence | Confidence (0-100) that the producer has in the correctness of the data. | long |
| luminar.country | Country of the location. | keyword |
| luminar.created | Time the object was created. | date |
| luminar.created_by_ref | STIX identifier of the identity that created the object. | keyword |
| luminar.description | Description of the object. | match_only_text |
| luminar.extensions.asn | Autonomous system number of the indicator. | long |
| luminar.extensions.cloud_provider | Whether the indicator belongs to a cloud provider. | boolean |
| luminar.extensions.collection_date | Time Luminar collected the object. | date |
| luminar.extensions.conviction_reasons | Reasons the indicator was convicted as malicious. | keyword |
| luminar.extensions.country | Country code associated with the indicator. | keyword |
| luminar.extensions.luminar_patching_priority_score | Luminar patching priority score of the vulnerability. | float |
| luminar.extensions.malware_names | Malware associated with the indicator. | keyword |
| luminar.extensions.protocols | Network protocols associated with the indicator. | keyword |
| luminar.extensions.resolving_domains | Domains resolving to the indicator. | keyword |
| luminar.extensions.score | Luminar risk score of the indicator. | long |
| luminar.extensions.targeted_industries | Industries targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.targeted_locations | Locations targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.targeted_system_names | Names of systems targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.targeted_system_types | Types of systems targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.targeted_system_versions | Versions of systems targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.threat_actors | Threat actors associated with the indicator. | keyword |
| luminar.extensions.threat_types | Threat types associated with the indicator. | keyword |
| luminar.extensions.url | Login URL the leaked credential is for. | keyword |
| luminar.external_references.description | Description of the external reference. | keyword |
| luminar.external_references.external_id | Identifier of the object in the external source. | keyword |
| luminar.external_references.source_name | Name of the source of the external reference, for example cve or mitre-attack. | keyword |
| luminar.external_references.url | URL of the external reference. | keyword |
| luminar.id | STIX identifier of the object. | keyword |
| luminar.identity_class | Type of entity the identity describes, for example organization or class. | keyword |
| luminar.indicator_match_eligible | True if the STIX pattern is a single positive equality, or OR alternatives of them, on values stored in dedicated ECS threat.indicator fields, so that a generic indicator match rule matching any one value is equivalent to the pattern. False for AND, FOLLOWEDBY or qualified patterns, negations and other operators, CIDR ranges, file sizes, properties without an ECS field and malformed patterns. Not set on indicators processed by earlier versions of the integration. | boolean |
| luminar.indicator_types | Categorization of the indicator. | keyword |
| luminar.ioc_expiration_date | Time after which the indicator is removed from the latest index. Taken from valid_until, or computed from the IOC Expiration Duration setting. | date |
| luminar.ioc_expiration_duration | IOC Expiration Duration setting used to compute ioc_expiration_date. | keyword |
| luminar.ioc_expiration_reason | How ioc_expiration_date was determined. | keyword |
| luminar.is_family | Whether the malware object represents a malware family rather than an instance. | boolean |
| luminar.labels | Labels (terms) describing the object. | keyword |
| luminar.malware_types | Types of the malware. | keyword |
| luminar.modified | Time the object was last modified. | date |
| luminar.name | Name of the object. | keyword |
| luminar.object_refs | STIX identifiers of the objects referred to by the report. | keyword |
| luminar.parent_directory_ref | STIX identifier of the directory that contains a file observable. | keyword |
| luminar.path | Path of a directory observable. | keyword |
| luminar.pattern | Detection pattern of the indicator. | keyword |
| luminar.pattern_type | Pattern language of the indicator, for example stix. | keyword |
| luminar.published | Time the report was published. | date |
| luminar.region | Region of the location. | keyword |
| luminar.report_types | Primary subjects of the report. | keyword |
| luminar.revoked | True if the producer has revoked the object (STIX revoked). Revoked objects are no longer considered valid. | boolean |
| luminar.sample_refs | STIX identifiers of file or artifact samples of the malware. | keyword |
| luminar.threat_actor_types | Types of the threat actor, for example criminal or nation-state. | keyword |
| luminar.type | STIX type of the object, for example indicator, malware, threat-actor, report, vulnerability, relationship, incident or user-account. | keyword |
| luminar.valid_from | Time from which the indicator is considered valid. | date |
| luminar.valid_until | Time after which the indicator is no longer considered valid. | date |
| luminar.value | Value of an IP address or domain name observable. | keyword |
| luminar.version | Version of the software. | keyword |
| message | For log events the message field contains the log message, optimized for viewing in a log viewer. For structured logs without an original message field, other fields can be concatenated to form a human-readable summary of the event. If multiple messages exist, they can be combined into one message. | match_only_text |
| related.hash | All the hashes seen on your event. Populating this field, then using it to search for hashes can help in situations where you're unsure what the hash algorithm is (and therefore which key name to search). | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| tags | List of keywords used to tag each event. | keyword |
| threat.feed.dashboard_id | The saved object ID of the dashboard belonging to the threat feed for displaying dashboard links to threat feeds in Kibana. | keyword |
| threat.feed.description | Description of the threat feed in a UI friendly format. | keyword |
| threat.feed.name | The name of the threat feed in UI friendly format. | keyword |
| threat.feed.reference | Reference information for the threat feed in a UI friendly format. | keyword |
| threat.framework | Name of the threat framework used to further categorize and classify the tactic and technique of the reported threat. Framework classification can be provided by detecting systems, evaluated at ingest time, or retrospectively tagged to events. | keyword |
| threat.group.alias | The alias(es) of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group alias(es). | keyword |
| threat.group.id | The id of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group id. | keyword |
| threat.group.name | The name of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group name. | keyword |
| threat.indicator.as.number | Unique number allocated to the autonomous system. The autonomous system number (ASN) uniquely identifies each network on the Internet. | long |
| threat.indicator.confidence | Identifies the vendor-neutral confidence rating using the None/Low/Medium/High scale defined in Appendix A of the STIX 2.1 framework. Vendor-specific confidence scales may be added as custom fields. | keyword |
| threat.indicator.description | Describes the type of action conducted by the threat. | keyword |
| threat.indicator.email.address | Identifies a threat indicator as an email address (irrespective of direction). | keyword |
| threat.indicator.file.directory | Directory where the file is located. It should include the drive letter, when appropriate. | keyword |
| threat.indicator.file.hash.md5 | MD5 hash. | keyword |
| threat.indicator.file.hash.sha1 | SHA1 hash. | keyword |
| threat.indicator.file.hash.sha256 | SHA256 hash. | keyword |
| threat.indicator.file.hash.sha512 | SHA512 hash. | keyword |
| threat.indicator.file.hash.ssdeep | SSDEEP hash. | keyword |
| threat.indicator.file.hash.tlsh | TLSH hash. | keyword |
| threat.indicator.file.name | Name of the file including the extension, without the directory. | keyword |
| threat.indicator.file.size | File size in bytes. Only relevant when `file.type` is "file". | long |
| threat.indicator.first_seen | The date and time when intelligence source first reported sighting this indicator. | date |
| threat.indicator.geo.country_iso_code | Country ISO code. | keyword |
| threat.indicator.id | The ID of the indicator used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. This field can have multiple values to allow for the identification of the same indicator across systems that use different ID formats. While not required, a common approach is to use a STIX 2.x indicator ID. | keyword |
| threat.indicator.ip | Identifies a threat indicator as an IP address (irrespective of direction). | ip |
| threat.indicator.last_seen | The date and time when intelligence source last reported sighting this indicator. | date |
| threat.indicator.modified_at | The date and time when intelligence source last modified information for this indicator. | date |
| threat.indicator.name | The display name indicator in an UI friendly format URL, IP address, email address, registry key, port number, hash value, or other relevant name can serve as the display name. | keyword |
| threat.indicator.provider | The name of the indicator's provider. | keyword |
| threat.indicator.registry.hive | Abbreviated name for the hive. | keyword |
| threat.indicator.registry.key | Hive-relative path of keys. | keyword |
| threat.indicator.registry.path | Full path, including hive, key and value | keyword |
| threat.indicator.type | Type of indicator as represented by Cyber Observable in STIX 2.0. | keyword |
| threat.indicator.url.domain | Domain of the url, such as "www.elastic.co". In some cases a URL may refer to an IP and/or port directly, without a domain name. In this case, the IP address would go to the `domain` field. If the URL contains a literal IPv6 address enclosed by `[` and `]` (IETF RFC 2732), the `[` and `]` characters should also be captured in the `domain` field. | keyword |
| threat.indicator.url.extension | The field contains the file extension from the original request url, excluding the leading dot. The file extension is only set if it exists, as not every url has a file extension. The leading period must not be included. For example, the value must be "png", not ".png". Note that when the file name has multiple extensions (example.tar.gz), only the last one should be captured ("gz", not "tar.gz"). | keyword |
| threat.indicator.url.fragment | Portion of the url after the `#`, such as "top". The `#` is not part of the fragment. | keyword |
| threat.indicator.url.full | If full URLs are important to your use case, they should be stored in `url.full`, whether this field is reconstructed or present in the event source. | wildcard |
| threat.indicator.url.full.text | Multi-field of `threat.indicator.url.full`. | match_only_text |
| threat.indicator.url.original | Unmodified original url as seen in the event source. Note that in network monitoring, the observed URL may be a full URL, whereas in access logs, the URL is often just represented as a path. This field is meant to represent the URL as it was observed, complete or not. | wildcard |
| threat.indicator.url.original.text | Multi-field of `threat.indicator.url.original`. | match_only_text |
| threat.indicator.url.password | Password of the request. | keyword |
| threat.indicator.url.path | Path of the request, such as "/search". | wildcard |
| threat.indicator.url.port | Port of the request, such as 443. | long |
| threat.indicator.url.query | The query field describes the query string of the request, such as "q=elasticsearch". The `?` is excluded from the query string. If a URL contains no `?`, there is no query field. If there is a `?` but no query, the query field exists with an empty string. The `exists` query can be used to differentiate between the two cases. | keyword |
| threat.indicator.url.scheme | Scheme of the request, such as "https". Note: The `:` is not part of the scheme. | keyword |
| threat.indicator.url.username | Username of the request. | keyword |
| threat.indicator.x509.serial_number | Unique serial number issued by the certificate authority. For consistency, this should be encoded in base 16 and formatted without colons and uppercase characters. | keyword |
| threat.software.alias | The alias(es) of the software for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® associated software description. | keyword |
| threat.software.id | The id of the software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software id. | keyword |
| threat.software.name | The name of the software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software name. | keyword |
| threat.software.type | The type of software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software type. | keyword |
| threat.tactic.id | The id of tactic used by this threat. You can use a MITRE ATT&CK® tactic, for example. (ex. https://attack.mitre.org/tactics/TA0002/ ) | keyword |
| threat.technique.id | The id of technique used by this threat. You can use a MITRE ATT&CK® technique, for example. (ex. https://attack.mitre.org/techniques/T1059/) | keyword |
| threat.technique.subtechnique.id | The full id of subtechnique used by this threat. You can use a MITRE ATT&CK® subtechnique, for example. (ex. https://attack.mitre.org/techniques/T1059/001/) | keyword |


An example event for `iocs` looks as following:

```json
{
    "@timestamp": "2026-12-07T03:01:05.677Z",
    "agent": {
        "ephemeral_id": "1358c56f-d52f-45bd-9379-586e049d7546",
        "id": "6fa7173c-d88c-461f-8229-1a37d13a12cb",
        "name": "elastic-agent-29435",
        "type": "filebeat",
        "version": "9.2.3"
    },
    "data_stream": {
        "dataset": "ti_luminar.iocs",
        "namespace": "79935",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6fa7173c-d88c-461f-8229-1a37d13a12cb",
        "snapshot": false,
        "version": "9.2.3"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "threat"
        ],
        "dataset": "ti_luminar.iocs",
        "id": "indicator--00000000-0000-5000-8000-000000000001",
        "ingested": "2026-12-21T01:01:40Z",
        "kind": "enrichment",
        "module": "ti_luminar",
        "original": "{\"confidence\":70,\"created\":\"2026-12-06T00:00:00.000Z\",\"created_by_ref\":\"identity--5bf1ac35-8d08-509e-b31a-044cb09b4199\",\"extensions\":{\"extension-definition--ddd2bf71-3c91-5f4d-8251-10cd685737c3\":{\"asn\":64500,\"cloud_provider\":false,\"collection_date\":\"2026-12-07T03:00:02.976Z\",\"country\":\"US\",\"extension_type\":\"property-extension\",\"luminar_tenant_id\":\"00000000-0000-0000-0000-000000000000\",\"resolving_domains\":[\"phish.example.com\",\"login.example.net\"],\"score\":52}},\"id\":\"indicator--00000000-0000-5000-8000-000000000001\",\"indicator_types\":[\"malicious-activity\"],\"labels\":[\"phishing\"],\"modified\":\"2026-12-07T03:01:05.677Z\",\"pattern\":\"[ipv4-addr:value = '192.0.2.10']\",\"pattern_type\":\"stix\",\"spec_version\":\"2.1\",\"type\":\"indicator\",\"valid_from\":\"2026-12-06T00:00:00.000Z\",\"valid_until\":\"2026-12-13T00:00:00.000Z\"}",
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
    "luminar": {
        "confidence": 70,
        "created": "2026-12-06T00:00:00.000Z",
        "created_by_ref": "identity--5bf1ac35-8d08-509e-b31a-044cb09b4199",
        "extensions": {
            "asn": 64500,
            "cloud_provider": false,
            "collection_date": "2026-12-07T03:00:02.976Z",
            "country": "US",
            "resolving_domains": [
                "phish.example.com",
                "login.example.net"
            ],
            "score": 52
        },
        "id": "indicator--00000000-0000-5000-8000-000000000001",
        "indicator_types": "malicious-activity",
        "ioc_expiration_date": "2026-12-13T00:00:00.000Z",
        "ioc_expiration_reason": "Expiration set from the valid_until field of the indicator",
        "labels": "phishing",
        "modified": "2026-12-07T03:01:05.677Z",
        "pattern": "[ipv4-addr:value = '192.0.2.10']",
        "pattern_type": "stix",
        "type": "indicator",
        "valid_from": "2026-12-06T00:00:00.000Z",
        "valid_until": "2026-12-13T00:00:00.000Z"
    },
    "related": {
        "hosts": [
            "phish.example.com",
            "login.example.net"
        ],
        "ip": [
            "192.0.2.10"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "luminar-iocs"
    ],
    "threat": {
        "feed": {
            "dashboard_id": "ti_luminar-f552336a-3816-409d-956b-468ab87282fa",
            "description": "Indicators of compromise from the Luminar IOCs collection.",
            "name": "Luminar IOCs",
            "reference": "https://www.cognyte.com/solutions/external-threat-intelligence/"
        },
        "indicator": {
            "as": {
                "number": 64500
            },
            "confidence": "High",
            "first_seen": "2026-12-06T00:00:00.000Z",
            "geo": {
                "country_iso_code": "US"
            },
            "ip": "192.0.2.10",
            "last_seen": "2026-12-07T03:00:02.976Z",
            "modified_at": "2026-12-07T03:01:05.677Z",
            "name": "192.0.2.10",
            "provider": "Cognyte Luminar",
            "type": "ipv4-addr"
        }
    }
}
```

### Cyber Feeds

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. Time the STIX object was last modified, or collected for observables without a modified time. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| error.message | Error message. | match_only_text |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.id | Unique ID to describe the event. | keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| input.type | Input type. | keyword |
| labels.is_ioc_transform_source | Indicates whether an IOC is in the raw source data stream, or the in latest destination index. | constant_keyword |
| luminar.aliases | Alternative names of a malware, threat actor or campaign. | keyword |
| luminar.capabilities | Capabilities of the malware. | keyword |
| luminar.confidence | Confidence (0-100) that the producer has in the correctness of the data. | long |
| luminar.country | Country of the location. | keyword |
| luminar.created | Time the object was created. | date |
| luminar.created_by_ref | STIX identifier of the identity that created the object. | keyword |
| luminar.description | Description of the object. | match_only_text |
| luminar.extensions.asn | Autonomous system number of the indicator. | long |
| luminar.extensions.cloud_provider | Whether the indicator belongs to a cloud provider. | boolean |
| luminar.extensions.collection_date | Time Luminar collected the object. | date |
| luminar.extensions.conviction_reasons | Reasons the indicator was convicted as malicious. | keyword |
| luminar.extensions.country | Country code associated with the indicator. | keyword |
| luminar.extensions.luminar_is_dark_web_exploit | Whether an exploit for the vulnerability is traded on the dark web. | boolean |
| luminar.extensions.luminar_is_exploit_in_the_wild | Whether the vulnerability is exploited in the wild. | boolean |
| luminar.extensions.luminar_is_exploit_published | Whether an exploit for the vulnerability has been published. | boolean |
| luminar.extensions.luminar_is_exploitable | Whether the vulnerability is exploitable. | boolean |
| luminar.extensions.luminar_is_linked_to_malware | Whether the vulnerability is linked to malware. | boolean |
| luminar.extensions.luminar_patching_priority | Luminar patching priority of the vulnerability. | long |
| luminar.extensions.luminar_patching_priority_score | Luminar patching priority score of the vulnerability. | float |
| luminar.extensions.malware_names | Malware associated with the indicator. | keyword |
| luminar.extensions.protocols | Network protocols associated with the indicator. | keyword |
| luminar.extensions.resolving_domains | Domains resolving to the indicator. | keyword |
| luminar.extensions.score | Luminar risk score of the indicator. | long |
| luminar.extensions.targeted_industries | Industries targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.targeted_locations | Locations targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.targeted_system_names | Names of systems targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.targeted_system_types | Types of systems targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.targeted_system_versions | Versions of systems targeted by the activity associated with the indicator. | keyword |
| luminar.extensions.threat_actors | Threat actors associated with the indicator. | keyword |
| luminar.extensions.threat_types | Threat types associated with the indicator. | keyword |
| luminar.extensions.url | Login URL the leaked credential is for. | keyword |
| luminar.extensions.x_cvss | CVSS data of the vulnerability, keyed by CVSS version. | flattened |
| luminar.external_references.description | Description of the external reference. | keyword |
| luminar.external_references.external_id | Identifier of the object in the external source. | keyword |
| luminar.external_references.source_name | Name of the source of the external reference, for example cve or mitre-attack. | keyword |
| luminar.external_references.url | URL of the external reference. | keyword |
| luminar.id | STIX identifier of the object. | keyword |
| luminar.identity_class | Type of entity the identity describes, for example organization or class. | keyword |
| luminar.indicator_match_eligible | True if the STIX pattern is a single positive equality, or OR alternatives of them, on values stored in dedicated ECS threat.indicator fields, so that a generic indicator match rule matching any one value is equivalent to the pattern. False for AND, FOLLOWEDBY or qualified patterns, negations and other operators, CIDR ranges, file sizes, properties without an ECS field and malformed patterns. Not set on indicators processed by earlier versions of the integration. | boolean |
| luminar.indicator_types | Categorization of the indicator. | keyword |
| luminar.ioc_expiration_date | Time after which the indicator is removed from the latest index. Taken from valid_until, or computed from the IOC Expiration Duration setting. | date |
| luminar.ioc_expiration_duration | IOC Expiration Duration setting used to compute ioc_expiration_date. | keyword |
| luminar.ioc_expiration_reason | How ioc_expiration_date was determined. | keyword |
| luminar.is_family | Whether the malware object represents a malware family rather than an instance. | boolean |
| luminar.labels | Labels (terms) describing the object. | keyword |
| luminar.malware_types | Types of the malware. | keyword |
| luminar.modified | Time the object was last modified. | date |
| luminar.name | Name of the object. | keyword |
| luminar.object_refs | STIX identifiers of the objects referred to by the report. | keyword |
| luminar.parent_directory_ref | STIX identifier of the directory that contains a file observable. | keyword |
| luminar.path | Path of a directory observable. | keyword |
| luminar.pattern | Detection pattern of the indicator. | keyword |
| luminar.pattern_type | Pattern language of the indicator, for example stix. | keyword |
| luminar.published | Time the report was published. | date |
| luminar.region | Region of the location. | keyword |
| luminar.relationship_pattern | Relationship summarized as "\<source type\> \<relationship type\> \<target type\>", for example "threat-actor uses malware". | keyword |
| luminar.relationship_type | Type of the relationship, for example indicates, uses, targets or related-to. | keyword |
| luminar.report_types | Primary subjects of the report. | keyword |
| luminar.revoked | True if the producer has revoked the object (STIX revoked). Revoked objects are no longer considered valid. | boolean |
| luminar.sample_refs | STIX identifiers of file or artifact samples of the malware. | keyword |
| luminar.source_object.created | Time the source object was created. | date |
| luminar.source_object.name | Name of the source object (account login for user accounts, value for observables). | keyword |
| luminar.source_object.type | STIX type of the source object. | keyword |
| luminar.source_object.valid_from | Time from which the source indicator is valid. | date |
| luminar.source_object.valid_until | Time until which the source indicator is valid. | date |
| luminar.source_ref | STIX identifier of the source object of the relationship. | keyword |
| luminar.target_object.created | Time the target object was created. | date |
| luminar.target_object.name | Name of the target object (account login for user accounts, value for observables). | keyword |
| luminar.target_object.type | STIX type of the target object. | keyword |
| luminar.target_object.valid_from | Time from which the target indicator is valid. | date |
| luminar.target_object.valid_until | Time until which the target indicator is valid. | date |
| luminar.target_ref | STIX identifier of the target object of the relationship. | keyword |
| luminar.threat_actor_types | Types of the threat actor, for example criminal or nation-state. | keyword |
| luminar.type | STIX type of the object, for example indicator, malware, threat-actor, report, vulnerability, relationship, incident or user-account. | keyword |
| luminar.valid_from | Time from which the indicator is considered valid. | date |
| luminar.valid_until | Time after which the indicator is no longer considered valid. | date |
| luminar.value | Value of an IP address or domain name observable. | keyword |
| luminar.version | Version of the software. | keyword |
| message | For log events the message field contains the log message, optimized for viewing in a log viewer. For structured logs without an original message field, other fields can be concatenated to form a human-readable summary of the event. If multiple messages exist, they can be combined into one message. | match_only_text |
| related.hash | All the hashes seen on your event. Populating this field, then using it to search for hashes can help in situations where you're unsure what the hash algorithm is (and therefore which key name to search). | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| tags | List of keywords used to tag each event. | keyword |
| threat.feed.dashboard_id | The saved object ID of the dashboard belonging to the threat feed for displaying dashboard links to threat feeds in Kibana. | keyword |
| threat.feed.description | Description of the threat feed in a UI friendly format. | keyword |
| threat.feed.name | The name of the threat feed in UI friendly format. | keyword |
| threat.feed.reference | Reference information for the threat feed in a UI friendly format. | keyword |
| threat.framework | Name of the threat framework used to further categorize and classify the tactic and technique of the reported threat. Framework classification can be provided by detecting systems, evaluated at ingest time, or retrospectively tagged to events. | keyword |
| threat.group.alias | The alias(es) of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group alias(es). | keyword |
| threat.group.id | The id of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group id. | keyword |
| threat.group.name | The name of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group name. | keyword |
| threat.indicator.as.number | Unique number allocated to the autonomous system. The autonomous system number (ASN) uniquely identifies each network on the Internet. | long |
| threat.indicator.confidence | Identifies the vendor-neutral confidence rating using the None/Low/Medium/High scale defined in Appendix A of the STIX 2.1 framework. Vendor-specific confidence scales may be added as custom fields. | keyword |
| threat.indicator.description | Describes the type of action conducted by the threat. | keyword |
| threat.indicator.email.address | Identifies a threat indicator as an email address (irrespective of direction). | keyword |
| threat.indicator.file.directory | Directory where the file is located. It should include the drive letter, when appropriate. | keyword |
| threat.indicator.file.hash.md5 | MD5 hash. | keyword |
| threat.indicator.file.hash.sha1 | SHA1 hash. | keyword |
| threat.indicator.file.hash.sha256 | SHA256 hash. | keyword |
| threat.indicator.file.hash.sha512 | SHA512 hash. | keyword |
| threat.indicator.file.hash.ssdeep | SSDEEP hash. | keyword |
| threat.indicator.file.hash.tlsh | TLSH hash. | keyword |
| threat.indicator.file.name | Name of the file including the extension, without the directory. | keyword |
| threat.indicator.file.size | File size in bytes. Only relevant when `file.type` is "file". | long |
| threat.indicator.first_seen | The date and time when intelligence source first reported sighting this indicator. | date |
| threat.indicator.geo.country_iso_code | Country ISO code. | keyword |
| threat.indicator.id | The ID of the indicator used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. This field can have multiple values to allow for the identification of the same indicator across systems that use different ID formats. While not required, a common approach is to use a STIX 2.x indicator ID. | keyword |
| threat.indicator.ip | Identifies a threat indicator as an IP address (irrespective of direction). | ip |
| threat.indicator.last_seen | The date and time when intelligence source last reported sighting this indicator. | date |
| threat.indicator.modified_at | The date and time when intelligence source last modified information for this indicator. | date |
| threat.indicator.name | The display name indicator in an UI friendly format URL, IP address, email address, registry key, port number, hash value, or other relevant name can serve as the display name. | keyword |
| threat.indicator.provider | The name of the indicator's provider. | keyword |
| threat.indicator.registry.hive | Abbreviated name for the hive. | keyword |
| threat.indicator.registry.key | Hive-relative path of keys. | keyword |
| threat.indicator.registry.path | Full path, including hive, key and value | keyword |
| threat.indicator.type | Type of indicator as represented by Cyber Observable in STIX 2.0. | keyword |
| threat.indicator.url.domain | Domain of the url, such as "www.elastic.co". In some cases a URL may refer to an IP and/or port directly, without a domain name. In this case, the IP address would go to the `domain` field. If the URL contains a literal IPv6 address enclosed by `[` and `]` (IETF RFC 2732), the `[` and `]` characters should also be captured in the `domain` field. | keyword |
| threat.indicator.url.extension | The field contains the file extension from the original request url, excluding the leading dot. The file extension is only set if it exists, as not every url has a file extension. The leading period must not be included. For example, the value must be "png", not ".png". Note that when the file name has multiple extensions (example.tar.gz), only the last one should be captured ("gz", not "tar.gz"). | keyword |
| threat.indicator.url.fragment | Portion of the url after the `#`, such as "top". The `#` is not part of the fragment. | keyword |
| threat.indicator.url.full | If full URLs are important to your use case, they should be stored in `url.full`, whether this field is reconstructed or present in the event source. | wildcard |
| threat.indicator.url.full.text | Multi-field of `threat.indicator.url.full`. | match_only_text |
| threat.indicator.url.original | Unmodified original url as seen in the event source. Note that in network monitoring, the observed URL may be a full URL, whereas in access logs, the URL is often just represented as a path. This field is meant to represent the URL as it was observed, complete or not. | wildcard |
| threat.indicator.url.original.text | Multi-field of `threat.indicator.url.original`. | match_only_text |
| threat.indicator.url.password | Password of the request. | keyword |
| threat.indicator.url.path | Path of the request, such as "/search". | wildcard |
| threat.indicator.url.port | Port of the request, such as 443. | long |
| threat.indicator.url.query | The query field describes the query string of the request, such as "q=elasticsearch". The `?` is excluded from the query string. If a URL contains no `?`, there is no query field. If there is a `?` but no query, the query field exists with an empty string. The `exists` query can be used to differentiate between the two cases. | keyword |
| threat.indicator.url.scheme | Scheme of the request, such as "https". Note: The `:` is not part of the scheme. | keyword |
| threat.indicator.url.username | Username of the request. | keyword |
| threat.indicator.x509.serial_number | Unique serial number issued by the certificate authority. For consistency, this should be encoded in base 16 and formatted without colons and uppercase characters. | keyword |
| threat.software.alias | The alias(es) of the software for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® associated software description. | keyword |
| threat.software.id | The id of the software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software id. | keyword |
| threat.software.name | The name of the software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software name. | keyword |
| threat.software.type | The type of software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software type. | keyword |
| threat.tactic.id | The id of tactic used by this threat. You can use a MITRE ATT&CK® tactic, for example. (ex. https://attack.mitre.org/tactics/TA0002/ ) | keyword |
| threat.technique.id | The id of technique used by this threat. You can use a MITRE ATT&CK® technique, for example. (ex. https://attack.mitre.org/techniques/T1059/) | keyword |
| threat.technique.subtechnique.id | The full id of subtechnique used by this threat. You can use a MITRE ATT&CK® subtechnique, for example. (ex. https://attack.mitre.org/techniques/T1059/001/) | keyword |
| vulnerability.classification | The classification of the vulnerability scoring system. For example (https://www.first.org/cvss/) | keyword |
| vulnerability.description | The description of the vulnerability that provides additional context of the vulnerability. For example (https://cve.mitre.org/about/faqs.html#cve_entry_descriptions_created) | keyword |
| vulnerability.description.text | Multi-field of `vulnerability.description`. | match_only_text |
| vulnerability.enumeration | The type of identifier used for this vulnerability. For example (https://cve.mitre.org/about/) | keyword |
| vulnerability.id | The identification (ID) is the number portion of a vulnerability entry. It includes a unique identification number for the vulnerability. For example (https://cve.mitre.org/about/faqs.html#what_is_cve_id) | keyword |
| vulnerability.reference | A resource that provides additional information, context, and mitigations for the identified vulnerability. | keyword |
| vulnerability.score.base | Scores can range from 0.0 to 10.0, with 10.0 being the most severe. Base scores cover an assessment for exploitability metrics (attack vector, complexity, privileges, and user interaction), impact metrics (confidentiality, integrity, and availability), and scope. For example (https://www.first.org/cvss/specification-document) | float |
| vulnerability.score.version | The National Vulnerability Database (NVD) provides qualitative severity rankings of "Low", "Medium", and "High" for CVSS v2.0 base score ranges in addition to the severity ratings for CVSS v3.0 as they are defined in the CVSS v3.0 specification. CVSS is owned and managed by FIRST.Org, Inc. (FIRST), a US-based non-profit organization, whose mission is to help computer security incident response teams across the world. For example (https://nvd.nist.gov/vuln-metrics/cvss) | keyword |
| vulnerability.severity | The severity of the vulnerability can help with metrics and internal prioritization regarding remediation. For example (https://nvd.nist.gov/vuln-metrics/cvss) | keyword |


An example event for `cyberfeeds` looks as following:

```json
{
    "@timestamp": "2026-12-07T00:16:42.417Z",
    "agent": {
        "ephemeral_id": "0ca62606-ec55-4acc-9597-d5e6ddfa2c6a",
        "id": "52cbd5e5-0dac-441d-b687-dfee654e2e2a",
        "name": "elastic-agent-44364",
        "type": "filebeat",
        "version": "9.2.3"
    },
    "data_stream": {
        "dataset": "ti_luminar.cyberfeeds",
        "namespace": "46716",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "52cbd5e5-0dac-441d-b687-dfee654e2e2a",
        "snapshot": false,
        "version": "9.2.3"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "vulnerability"
        ],
        "dataset": "ti_luminar.cyberfeeds",
        "id": "vulnerability--00000000-0000-5000-8000-000000000110",
        "ingested": "2026-12-21T01:00:41Z",
        "kind": "enrichment",
        "module": "ti_luminar",
        "original": "{\"created\":\"2017-09-13T01:29:12.193Z\",\"created_by_ref\":\"identity--5bf1ac35-8d08-509e-b31a-044cb09b4199\",\"description\":\"Example remote code execution vulnerability.\",\"extensions\":{\"extension-definition--974e348d-15ea-4911-a37a-a822f4ccfc08\":{\"extension_type\":\"property-extension\",\"luminar_is_dark_web_exploit\":false,\"luminar_is_exploit_in_the_wild\":true,\"luminar_is_exploit_published\":false,\"luminar_is_exploitable\":true,\"luminar_is_linked_to_malware\":false,\"luminar_patching_priority\":2,\"luminar_patching_priority_score\":7.3,\"luminar_tenant_id\":\"00000000-0000-0000-0000-000000000000\",\"x_cvss\":{\"V3_1\":{\"baseScore\":\"7.8\",\"baseSeverity\":\"HIGH\",\"vectorString\":\"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H\"}}}},\"external_references\":[{\"external_id\":\"CVE-2017-8759\",\"source_name\":\"cve\"},{\"description\":\"Third Party Advisory\",\"source_name\":\"nvd\",\"url\":\"https://nvd.nist.gov/vuln/detail/CVE-2017-8759\"}],\"id\":\"vulnerability--00000000-0000-5000-8000-000000000110\",\"modified\":\"2026-12-07T00:16:42.417Z\",\"name\":\"CVE-2017-8759\",\"spec_version\":\"2.1\",\"type\":\"vulnerability\"}",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "labels": {
        "is_ioc_transform_source": "true"
    },
    "luminar": {
        "created": "2017-09-13T01:29:12.193Z",
        "created_by_ref": "identity--5bf1ac35-8d08-509e-b31a-044cb09b4199",
        "description": "Example remote code execution vulnerability.",
        "extensions": {
            "luminar_is_dark_web_exploit": false,
            "luminar_is_exploit_in_the_wild": true,
            "luminar_is_exploit_published": false,
            "luminar_is_exploitable": true,
            "luminar_is_linked_to_malware": false,
            "luminar_patching_priority": 2,
            "luminar_patching_priority_score": 7.3,
            "x_cvss": {
                "V3_1": {
                    "baseScore": "7.8",
                    "baseSeverity": "HIGH",
                    "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
                }
            }
        },
        "external_references": {
            "description": "Third Party Advisory",
            "external_id": "CVE-2017-8759",
            "source_name": [
                "cve",
                "nvd"
            ],
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2017-8759"
        },
        "id": "vulnerability--00000000-0000-5000-8000-000000000110",
        "modified": "2026-12-07T00:16:42.417Z",
        "name": "CVE-2017-8759",
        "type": "vulnerability"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "luminar-cyberfeeds"
    ],
    "threat": {
        "feed": {
            "dashboard_id": "ti_luminar-46b5b459-6dc6-480d-a857-59cdf5b0b745",
            "description": "Indicators and threat context from the Luminar Cyber Feeds collection.",
            "name": "Luminar Cyber Feeds",
            "reference": "https://www.cognyte.com/solutions/external-threat-intelligence/"
        }
    },
    "vulnerability": {
        "classification": "CVSS",
        "description": "Example remote code execution vulnerability.",
        "enumeration": "CVE",
        "id": "CVE-2017-8759",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2017-8759",
        "score": {
            "base": 7.8,
            "version": "3.1"
        },
        "severity": "High"
    }
}
```

### Leaked Records

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. Time the STIX object was last modified, or collected for observables without a modified time. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| error.message | Error message. | match_only_text |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.id | Unique ID to describe the event. | keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.risk_score | Risk score or priority of the event (e.g. security solutions). Use your system's original value here. | float |
| input.type | Input type. | keyword |
| labels.is_ioc_transform_source | Indicates whether an IOC is in the raw source data stream, or the in latest destination index. | constant_keyword |
| luminar.account_login | Login of the leaked user account. | keyword |
| luminar.account_type | Type of the leaked user account. | keyword |
| luminar.aliases | Alternative names of a malware, threat actor or campaign. | keyword |
| luminar.capabilities | Capabilities of the malware. | keyword |
| luminar.confidence | Confidence (0-100) that the producer has in the correctness of the data. | long |
| luminar.country | Country of the location. | keyword |
| luminar.created | Time the object was created. | date |
| luminar.created_by_ref | STIX identifier of the identity that created the object. | keyword |
| luminar.credential | Leaked password of the user account. `REDACTED` unless the Redact Leaked Credentials setting is disabled. | keyword |
| luminar.description | Description of the object. | match_only_text |
| luminar.display_name | Display name of the leaked user account. | keyword |
| luminar.extensions.collection_date | Time Luminar collected the object. | date |
| luminar.extensions.computer_name | Name of the infected computer the credentials were stolen from. | keyword |
| luminar.extensions.credential_is_fresh | Whether the leaked credential has not been seen before. | boolean |
| luminar.extensions.luminar_patching_priority_score | Luminar patching priority score of the vulnerability. | float |
| luminar.extensions.luminar_threat_score | Luminar threat score of the leaked records incident. | long |
| luminar.extensions.monitoring_plan_terms | Monitored assets (for example domains) the leaked credential matched. | keyword |
| luminar.extensions.source | Source of the leaked credential, for example telegram or leaksites. | keyword |
| luminar.extensions.status | Status of the leaked credential. | keyword |
| luminar.extensions.url | Login URL the leaked credential is for. | keyword |
| luminar.external_references.description | Description of the external reference. | keyword |
| luminar.external_references.external_id | Identifier of the object in the external source. | keyword |
| luminar.external_references.source_name | Name of the source of the external reference, for example cve or mitre-attack. | keyword |
| luminar.external_references.url | URL of the external reference. | keyword |
| luminar.id | STIX identifier of the object. | keyword |
| luminar.identity_class | Type of entity the identity describes, for example organization or class. | keyword |
| luminar.ioc_expiration_date | Time after which the indicator is removed from the latest index. Taken from valid_until, or computed from the IOC Expiration Duration setting. | date |
| luminar.ioc_expiration_duration | IOC Expiration Duration setting used to compute ioc_expiration_date. | keyword |
| luminar.ioc_expiration_reason | How ioc_expiration_date was determined. | keyword |
| luminar.is_family | Whether the malware object represents a malware family rather than an instance. | boolean |
| luminar.labels | Labels (terms) describing the object. | keyword |
| luminar.malware_types | Types of the malware. | keyword |
| luminar.modified | Time the object was last modified. | date |
| luminar.name | Name of the object. | keyword |
| luminar.object_refs | STIX identifiers of the objects referred to by the report. | keyword |
| luminar.parent_directory_ref | STIX identifier of the directory that contains a file observable. | keyword |
| luminar.path | Path of a directory observable. | keyword |
| luminar.published | Time the report was published. | date |
| luminar.region | Region of the location. | keyword |
| luminar.relationship_pattern | Relationship summarized as "\<source type\> \<relationship type\> \<target type\>", for example "threat-actor uses malware". | keyword |
| luminar.relationship_type | Type of the relationship, for example indicates, uses, targets or related-to. | keyword |
| luminar.report_types | Primary subjects of the report. | keyword |
| luminar.revoked | True if the producer has revoked the object (STIX revoked). Revoked objects are no longer considered valid. | boolean |
| luminar.sample_refs | STIX identifiers of file or artifact samples of the malware. | keyword |
| luminar.source_object.collection_date | Time Luminar collected the source object. | date |
| luminar.source_object.created | Time the source object was created. | date |
| luminar.source_object.credential_is_fresh | Whether the leaked credential had not been seen before. | boolean |
| luminar.source_object.monitoring_plan_terms | Monitored assets a leaked user account matched. | keyword |
| luminar.source_object.name | Name of the source object (account login for user accounts, value for observables). | keyword |
| luminar.source_object.source | Source of a leaked user account, for example telegram or leaksites. | keyword |
| luminar.source_object.threat_score | Luminar threat score of a leaked records incident. | long |
| luminar.source_object.type | STIX type of the source object. | keyword |
| luminar.source_object.url | Login URL of a leaked user account. | keyword |
| luminar.source_ref | STIX identifier of the source object of the relationship. | keyword |
| luminar.target_object.collection_date | Time Luminar collected the target object. | date |
| luminar.target_object.created | Time the target object was created. | date |
| luminar.target_object.credential_is_fresh | Whether the leaked credential had not been seen before. | boolean |
| luminar.target_object.monitoring_plan_terms | Monitored assets a leaked user account matched. | keyword |
| luminar.target_object.name | Name of the target object (account login for user accounts, value for observables). | keyword |
| luminar.target_object.source | Source of a leaked user account, for example telegram or leaksites. | keyword |
| luminar.target_object.threat_score | Luminar threat score of a leaked records incident. | long |
| luminar.target_object.type | STIX type of the target object. | keyword |
| luminar.target_object.url | Login URL of a leaked user account. | keyword |
| luminar.target_ref | STIX identifier of the target object of the relationship. | keyword |
| luminar.threat_actor_types | Types of the threat actor, for example criminal or nation-state. | keyword |
| luminar.type | STIX type of the object, for example indicator, malware, threat-actor, report, vulnerability, relationship, incident or user-account. | keyword |
| luminar.user_id | Identifier of the leaked user account. | keyword |
| luminar.value | Value of an IP address or domain name observable. | keyword |
| luminar.version | Version of the software. | keyword |
| message | For log events the message field contains the log message, optimized for viewing in a log viewer. For structured logs without an original message field, other fields can be concatenated to form a human-readable summary of the event. If multiple messages exist, they can be combined into one message. | match_only_text |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| tags | List of keywords used to tag each event. | keyword |
| threat.feed.dashboard_id | The saved object ID of the dashboard belonging to the threat feed for displaying dashboard links to threat feeds in Kibana. | keyword |
| threat.feed.description | Description of the threat feed in a UI friendly format. | keyword |
| threat.feed.name | The name of the threat feed in UI friendly format. | keyword |
| threat.feed.reference | Reference information for the threat feed in a UI friendly format. | keyword |
| threat.group.alias | The alias(es) of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group alias(es). | keyword |
| threat.group.id | The id of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group id. | keyword |
| threat.group.name | The name of the group for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® group name. | keyword |
| threat.software.alias | The alias(es) of the software for a set of related intrusion activity that are tracked by a common name in the security community. While not required, you can use a MITRE ATT&CK® associated software description. | keyword |
| threat.software.id | The id of the software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software id. | keyword |
| threat.software.name | The name of the software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software name. | keyword |
| threat.software.type | The type of software used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. While not required, you can use a MITRE ATT&CK® software type. | keyword |
| user.email | User email address. | keyword |
| user.full_name | User's full name, if available. | keyword |
| user.full_name.text | Multi-field of `user.full_name`. | match_only_text |
| user.id | Unique identifier of the user. | keyword |
| user.name | Short name or login of the user. | keyword |
| user.name.text | Multi-field of `user.name`. | match_only_text |


An example event for `leakedrecords` looks as following:

```json
{
    "@timestamp": "2026-12-07T03:02:08.696Z",
    "agent": {
        "ephemeral_id": "e11863ad-c6c8-4d3d-96d9-a8f71192cf0b",
        "id": "d07ca5b9-8e43-4bd7-82a4-ac7b51b7a0d3",
        "name": "elastic-agent-18097",
        "type": "filebeat",
        "version": "9.2.3"
    },
    "data_stream": {
        "dataset": "ti_luminar.leakedrecords",
        "namespace": "56016",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "d07ca5b9-8e43-4bd7-82a4-ac7b51b7a0d3",
        "snapshot": false,
        "version": "9.2.3"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "threat"
        ],
        "dataset": "ti_luminar.leakedrecords",
        "id": "relationship--00000000-0000-5000-8000-000000000209",
        "ingested": "2026-12-21T01:02:40Z",
        "kind": "enrichment",
        "module": "ti_luminar",
        "original": "{\"created\":\"2026-12-06T00:00:00.000Z\",\"extensions\":{\"extension-definition--ddd2bf71-3c91-5f4d-8251-10cd685737c3\":{\"extension_type\":\"property-extension\",\"luminar_tenant_id\":\"00000000-0000-0000-0000-000000000000\"}},\"id\":\"relationship--00000000-0000-5000-8000-000000000209\",\"modified\":\"2026-12-07T03:02:08.696Z\",\"relationship_type\":\"related-to\",\"source_ref\":\"user-account--00000000-0000-5000-8000-000000000203\",\"spec_version\":\"2.1\",\"target_ref\":\"incident--00000000-0000-5000-8000-000000000201\",\"type\":\"relationship\"}"
    },
    "input": {
        "type": "cel"
    },
    "labels": {
        "is_ioc_transform_source": "true"
    },
    "luminar": {
        "created": "2026-12-06T00:00:00.000Z",
        "id": "relationship--00000000-0000-5000-8000-000000000209",
        "modified": "2026-12-07T03:02:08.696Z",
        "relationship_pattern": "user-account related-to incident",
        "relationship_type": "related-to",
        "source_object": {
            "credential_is_fresh": true,
            "monitoring_plan_terms": "example.com",
            "name": "jane.doe@example.com",
            "source": "telegram",
            "type": "user-account",
            "url": "example.com/login"
        },
        "source_ref": "user-account--00000000-0000-5000-8000-000000000203",
        "target_object": {
            "collection_date": "2026-11-17T19:07:23.222Z",
            "created": "2026-11-15T00:00:00.000Z",
            "name": "Example_ULP_11-14-2026.txt",
            "threat_score": 71,
            "type": "incident"
        },
        "target_ref": "incident--00000000-0000-5000-8000-000000000201",
        "type": "relationship"
    },
    "related": {
        "user": [
            "jane.doe@example.com"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "luminar-leakedrecords"
    ],
    "threat": {
        "feed": {
            "dashboard_id": "ti_luminar-6880a511-8f1d-41d1-b2a0-0b44dc254eed",
            "description": "Leaked credentials and related incidents from the Luminar Leaked Records collection.",
            "name": "Luminar Leaked Records",
            "reference": "https://www.cognyte.com/solutions/external-threat-intelligence/"
        }
    },
    "user": {
        "email": "jane.doe@example.com",
        "name": "jane.doe@example.com"
    }
}
```
