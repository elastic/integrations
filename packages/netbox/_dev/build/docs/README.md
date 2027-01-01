# NetBox Integration

This integration is for [NetBox](https://netboxlabs.com/). It supports retrieving devices, IP addresses, and prefixes from the NetBox API.

## Setup

Retrieve an [API token](https://netboxlabs.com/docs/netbox/integrations/rest-api/#initial-token-provisioning) from your NetBox Server and update the URL to your NetBox Server.

## Compatibility

The NetBox module has been developed with and tested against the [community edition](https://github.com/netbox-community/netbox) version 4.3.5

## Logs

### Devices

Collects devices from the [Devices API](https://demo.netbox.dev/api/schema/swagger-ui/#/dcim/dcim_devices_list).

{{event "devices"}}

{{fields "devices"}}

### IPs

Collects IP addresses from the [IP Addresses API](https://demo.netbox.dev/api/schema/swagger-ui/#/ipam/ipam_ip_addresses_list).

{{event "ips"}}

{{fields "ips"}}

### Prefixes

Collects prefixes from the [Prefixes API](https://demo.netbox.dev/api/schema/swagger-ui/#/ipam/ipam_prefixes_list).

By default, the integration requests only prefixes updated since the previous
poll. Enable **Collect Full Prefix Snapshots** to request every prefix matching
the configured query parameters on each snapshot interval. Full snapshots run
every 24 hours by default. The optional **NetBox Query Parameters** setting
accepts a URL-encoded query string without a leading question mark, such as
`tenant_id=1&family=4`.

Full-snapshot events record the collection time in `netbox.snapshot.time` and
retain the NetBox source timestamps in `netbox.created` and
`netbox.last_updated`. They also include inclusive IP boundaries in
`netbox.prefix.range_start` and `netbox.prefix.range_end`.

The package installs a managed continuous transform that writes the newest full
snapshot for each `netbox.url` to the lookup index alias
`netbox.prefix_lookup`. The transform ignores incremental events and pipeline
errors. Its retention policy removes prefixes whose latest full-snapshot
observation is older than 72 hours when the transform completes a checkpoint.
If collection stops or an empty snapshot produces no events, a checkpoint might
not complete and stale lookup documents can remain. Every lookup query must
therefore filter on `netbox.snapshot.time`. With the default daily snapshot
interval, a two-day freshness window allows one missed collection.

The following ES|QL example enriches source IP addresses with a current NetBox
prefix while retaining logs that have no matching prefix:

```esql
FROM logs-*
| WHERE source.ip IS NOT NULL
| DROP netbox.prefix.range_start, netbox.prefix.range_end
| LOOKUP JOIN netbox.prefix_lookup ON source.ip >= netbox.prefix.range_start AND source.ip <= netbox.prefix.range_end
| EVAL netbox_prefix_is_current = netbox.snapshot.time IS NULL OR netbox.snapshot.time > NOW() - 2 days
| EVAL netbox.display = CASE(netbox_prefix_is_current, netbox.display), netbox.prefix._depth = CASE(netbox_prefix_is_current, netbox.prefix._depth), netbox.tenant.name = CASE(netbox_prefix_is_current, netbox.tenant.name), netbox.snapshot.time = CASE(netbox_prefix_is_current, netbox.snapshot.time)
| DROP netbox_prefix_is_current
| KEEP @timestamp, source.ip, netbox.display, netbox.prefix._depth, netbox.tenant.name, netbox.snapshot.time
```

The `EVAL` expressions clear stale NetBox values while retaining the source log.
This also covers a source IP that matches only stale lookup documents.

Use `netbox.display` when a query needs the original CIDR string because ES|QL
does not project the `ip_range` value in `netbox.prefix.prefix`. The
`netbox.tags` and `netbox.custom_fields` fields use `nested` and `flattened`
mappings and cannot be projected directly as dot-path columns in ES|QL.

NetBox can contain overlapping prefixes, so one source IP can produce multiple
joined rows. Filter on fields such as `netbox.prefix._depth`,
`netbox.prefix.status.value`, or `netbox.prefix.vrf.name` when the use case
requires a narrower set of matches. A depth filter restricts matches to a known
hierarchy level; it does not calculate the longest-prefix match for each IP.

{{event "prefixes"}}

{{fields "prefixes"}}
