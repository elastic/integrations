# VMware NSX Advanced Load Balancer (Avi) Integration

The VMware NSX Advanced Load Balancer (Avi) integration receives, over syslog:

- **Application logs** streamed by the Service Engines (one JSON document per request): virtual service, client and server addresses,
  method, URI, host, response code, sizes, latency and the **WAF** verdict with the matched CRS rules.
- **Controller events** sent by a syslog *alert action*: virtual service and pool health (`VS_DOWN`, ...), configuration changes with the
  user and client address, and system events.

This brings load-balancer and WAF visibility into Elastic without the external Python scripts referenced in elastic/integrations#15133.

## What you can do with it

- Monitor WAF blocks and the CRS rules that fired per virtual service.
- Investigate HTTP traffic per client, URI and response code.
- Track virtual service health and configuration changes.

## Data streams

- **`log`**: Avi application (WAF) logs and controller events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

NSX Advanced Load Balancer / Avi 22.x and later with log streaming to syslog (JSON) and syslog alert actions.

## Setup

1. **Application logs**: in the Avi Controller open the virtual service **Analytics profile**, enable **Log streaming** (external logs),
   choose **Syslog**, JSON format, and set the address of your Elastic Agent and the port of this integration (default 9026).
2. **Events**: go to **Operations > Notifications > Syslog**, create a syslog notification pointing to the Elastic Agent, then reference it
   in an **Alert Action** used by the alert configurations you need (system events, config changes, VS/pool health).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **VMware NSX Advanced Load Balancer (Avi)** and select it.
3. Click **Add VMware NSX Advanced Load Balancer (Avi)**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

Avi application (WAF) logs and controller events.

{{event "log"}}

{{fields "log"}}
