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

{{event "prefixes"}}

{{fields "prefixes"}}
