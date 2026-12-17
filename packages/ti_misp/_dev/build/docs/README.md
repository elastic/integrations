# MISP Integration

The MISP integration uses the [REST API from the running MISP instance](https://www.circl.lu/doc/misp/automation/#automation-api) to retrieve indicators and Threat Intelligence.

## Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

## Logs

### Threat

The MISP integration configuration allows to set the polling interval, how far back it
should look initially, and optionally any filters used to filter the results.

The filters themselves are based on the [MISP API documentation](https://www.circl.lu/doc/misp/automation/#search) and should support all documented fields.

{{fields "threat"}}

{{event "threat"}}

### Threat Attributes

The MISP integration configuration allows to set the polling interval, how far back it should look initially, and optionally any filters used to filter the results. This datastream supports expiration of indicators of compromise (IOC).
This data stream uses the `/attributes/restSearch` API endpoint which returns more granular information regarding MISP attributes and additional information such as `decay_score`. Using `decay_score`, the integration makes the attribute as decayed/expired if `>= 50%` of the decaying models consider the attribute to be decayed. Inside the document, the field `decayed` is set to `true` if the attribute is considered decayed. More information on decaying models can be found [here](https://www.misp-project.org/2019/09/12/Decaying-Of-Indicators.html/#:~:text=Endpoint%3A%20attribute/restSearch).

#### Expiration of Indicators of Compromise (IOCs)
The ingested IOCs expire after certain duration which is indicated by the `decayed` field. An [Elastic Transform](https://www.elastic.co/guide/en/elasticsearch/reference/current/transforms.html) is created to facilitate only active IOCs be available to the end users. This transform creates destination indices named `logs-ti_misp_latest.dest_threat_attributes-*` which only contains active and unexpired IOCs. The latest destination index also has an alias named `logs-ti_misp_latest.threat_attributes`. When querying for active indicators or setting up indicator match rules, only use the latest destination indices or the alias to avoid false positives from expired IOCs. Dashboards for `Threat Attributes` datastream are also pointing to the latest destination indices containing active IoCs. Read [Data retention](#data-retention), which explains how the package avoids unbounded growth on source datastream `.ds-logs-ti_misp.threat_attributes-*` indices.

#### Incremental collection and the attribute timestamp
By default, each poll asks MISP for attributes whose own `timestamp` is greater than or equal to the newest attribute `timestamp` seen so far (the `timestamp` filter of `/attributes/restSearch`, ordered by `timestamp`). This works when attributes are created or edited on the MISP instance the integration polls, because MISP sets the attribute `timestamp` to the time of that change.

It does not work for attributes that arrive through MISP feeds or server-to-server synchronization. MISP keeps the `timestamp` supplied by the source organization for those attributes, so by the time they are imported locally their `timestamp` can already be older than the integration's cursor, and they are never returned. Publishing or republishing the event, or changing its threat level, does not help: those actions change the event's `timestamp` and `publish_timestamp`, not the attributes' `timestamp`. Editing the attributes does help, because the edit sets a new attribute `timestamp`.

Two settings address this:

- **Collect by Event Publish Time** changes the incremental filter from the attribute `timestamp` to the event `publish_timestamp` (ordered by `Event.publish_timestamp,Attribute.id`), and tracks the newest `publish_timestamp` seen. Every attribute of an event is then collected each time the event is published or republished, whatever the attributes' own timestamps. Consequences:
  - Attributes of events that have never been published are not collected.
  - Republishing an event re-sends all of its attributes. The document `_id` includes the event `publish_timestamp` in this mode, so each publication writes one new copy of every attribute (with an expiration counted from that publication, see below) and the latest-IOC index is refreshed; repeated polls of the same publication produce the same `_id` and are dropped on ingest.
  - The lower bound is inclusive, so every poll re-fetches all attributes of the most recently published event until a newer event is published. With the default `Attributes Limit` of 10, an event with 5,000 attributes costs about 500 requests per poll while it is the newest. Raise `Attributes Limit` (a few hundred to a thousand) and choose `Interval` accordingly when large events are published.
  - The default expiration (`IOC Expiration Duration`) counts from the latest of the attribute `timestamp`, `last_seen`, and the event `publish_timestamp`, so attributes with an old source `timestamp` are not expired on arrival. This only affects the fallback expiration; an attribute that MISP's decay models mark as decayed still arrives as `decayed: true`. In the default mode the attribute `timestamp` is always recent, so this only matters here.
  - In **MISP API Filters**, a `publish_timestamp` key is overwritten by the cursor or the `Initial Interval` window (as a `timestamp` key is in the default mode), and a `timestamp` key is removed because it would bound the attribute `timestamp` again. Other filters are kept.
  - `Initial Interval` then means "events published in the last N" on the first poll. Switching this setting on or off keeps the stored cursor; the first poll after the switch uses the old value as the lower bound, so it only re-fetches a short window.
- **Enable Refetch** (below) periodically ignores the cursor and re-fetches the whole `Initial Interval` window, which also picks up back-dated attributes as long as their `timestamp` falls inside that window. It is the option to use when unpublished events must be collected too, or when the decay-score refresh is wanted anyway. When **Collect by Event Publish Time** is also enabled, the refetch window applies to the event `publish_timestamp` instead: it re-fetches the attributes of events published within `Initial Interval`, and unpublished events are still not collected.

#### Refetch Mode
By default, the integration uses incremental updates, only fetching attributes that have been modified since the last poll (tracked via an internal cursor). However, MISP's decay scores are dynamic and decrease over time, which means an attribute's decay status may change without the attribute itself being modified. In such cases, incremental updates would not capture the updated decay state.

To address this, users can enable the `Enable Refetch` toggle. When enabled, the integration will:
1. **Perform a full refetch**: Every `Refetch Interval` (default 24 hours), the cursor is reset and all attributes from the configured `Initial Interval` are re-fetched from MISP.
2. **Update decay states**: Thanks to the re-ingest of all attributes with their current decay scores from MISP, it removes any that have since been marked as decayed from destination indices.

This approach ensures that:
- The destination indices stay aligned with MISP's current view of valid indicators
- Attributes that become decayed in MISP are automatically removed in the next refetch cycle from destination indices

**Note**: This mode will re-ingest all attributes within the `Initial Interval` window, which may result in higher data volume during the refetch period. Each refetch writes a new copy of every attribute to the source indices, so short refetch intervals amplify that volume. The transform handles deduplication via unique keys. Attributes already marked as decayed by MISP's decay models during ingestion will be removed immediately.

#### Handling Orphaned IOCs
Some IOCs may never get decayed/expired and will continue to stay in the latest destination indices `logs-ti_misp_latest.dest_threat_attributes-*`. To avoid any false positives from such orphaned IOCs, users are allowed to configure `IOC Expiration Duration` parameter while setting up the integration. This parameter deletes all data inside the destination indices `logs-ti_misp_latest.dest_threat_attributes-*` after this specified duration is reached, defaults to `90d` after attribute's `max(last_seen, timestamp)`, or `max(last_seen, timestamp, event publish_timestamp)` when **Collect by Event Publish Time** is enabled. Note that `IOC Expiration Duration` parameter only exists to add a fail-safe default expiration in case IOCs never expire.

#### Data retention

Threat indicators are re-collected across polling intervals, and the latest transform keeps the active, deduplicated view in its destination index. The source data streams therefore hold repeated copies of the same indicators.

The package bounds the growth of these source data streams with a retention that depends on the deployment type:

| Data stream | Self-managed and Elastic Cloud Hosted (ILM policy) | Serverless (data stream lifecycle) |
|---|---|---|
| `logs-ti_misp.threat_attributes-*` | `logs-ti_misp.threat_attributes-default_policy`: roll over after 2d, delete 3d after rollover | delete 5d after rollover |

On self-managed and Elastic Cloud Hosted deployments the ILM policy applies. The data stream lifecycle shipped with the package is not used there. ILM counts the delete age from the rollover of a backing index, so a document can remain for up to the rollover age plus the delete age. On Serverless, ILM is not available and the data stream lifecycle applies instead. It also works per backing index: Elasticsearch [rolls the write index over automatically](https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/data-stream-lifecycle-settings#cluster-lifecycle-default-rollover) on age, size, or document count, and [deletes a backing index once the retention has passed since it rolled over](https://www.elastic.co/docs/manage-data/lifecycle/data-stream#data-streams-lifecycle-how-it-works). A document therefore stays for the retention plus up to one rollover interval. The rollover age is derived from the retention and is an implementation detail that Elasticsearch may change. Where the package installs a transform, the transform's destination indices are not affected by either.

To keep data for a different period:

- Self-managed and Elastic Cloud Hosted: edit the ILM policy in Kibana under **Stack Management → Index Lifecycle Policies**, or with `PUT _ilm/policy/<policy name>`. A package upgrade reinstalls the package's ILM policies, so check your change after upgrading.
- Serverless: set the retention on the data stream, for example `PUT _data_stream/logs-ti_misp.threat_attributes-default/_lifecycle` with the body `{"data_retention": "90d"}`. Replace `default` with your namespace.

Versions before 1.48.2 installed this policy but did not apply it, so existing source indices use the default `logs` policy. After upgrading, the new policy applies from the next rollover. To apply it immediately, roll over the data stream with `POST logs-ti_misp.threat_attributes-<namespace>/_rollover`. Backing indices created before the upgrade keep their previous policy and can be deleted manually once they are older than 5 days.

{{fields "threat_attributes"}}

