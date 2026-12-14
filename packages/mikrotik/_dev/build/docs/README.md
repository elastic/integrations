# MikroTik RouterOS Integration

The MikroTik RouterOS integration receives RouterOS remote syslog and parses firewall rule matches (with `log=yes`),
logins and login failures (Winbox, SSH, web, API), DHCP leases and configuration changes into ECS. Today MikroTik's own guide
asks Elastic users to paste grok patterns into a custom pipeline; this package ships the parsing and field mappings.

## What you can do with it

- Search firewall rule matches by source, destination, port and interface.
- Detect login failures on Winbox, SSH and the web interface.
- Track DHCP leases and configuration changes on your routers.

## Data streams

- **`log`**: All RouterOS log topics sent over syslog.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

RouterOS 6.x and 7.x with BSD syslog remote logging (`bsd-syslog=yes`) or the default RouterOS remote format.

## Setup

On the router (replace the address with your Elastic Agent):

```
/system logging action add name=elastic target=remote remote=10.0.0.2 remote-port=9514 bsd-syslog=yes syslog-facility=local0
/system logging add action=elastic topics=info
/system logging add action=elastic topics=warning
/system logging add action=elastic topics=error
/system logging add action=elastic topics=critical
/system logging add action=elastic topics=firewall
```

Enable `log=yes` (and optionally `log-prefix`) on the firewall rules you want to see.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **MikroTik RouterOS** and select it.
3. Click **Add MikroTik RouterOS**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

All RouterOS log topics sent over syslog.

{{event "log"}}

{{fields "log"}}
