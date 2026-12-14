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
errors. It removes a prefix after the prefix has been absent from full snapshots
for 72 hours. With the default daily snapshot interval, queries can require a
snapshot from the last two days while allowing one missed collection before the
transform removes the entry.

The following ES|QL example enriches source IP addresses with a current NetBox
prefix:

```esql
FROM logs-*
| WHERE source.ip IS NOT NULL
| LOOKUP JOIN netbox.prefix_lookup ON source.ip >= netbox.prefix.range_start AND source.ip <= netbox.prefix.range_end
| WHERE netbox.snapshot.time > NOW() - 2 days
```

{{event "prefixes"}}

{{fields "prefixes"}}
