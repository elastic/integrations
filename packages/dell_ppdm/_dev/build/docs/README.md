# Dell PowerProtect Data Manager Integration

The Dell PowerProtect Data Manager (PPDM) integration collects backup, restore and replication activities and system
alerts from the [PPDM REST API](https://developer.dell.com/apis/4378/versions/19.19.0/docs/introduction.md). Failed or missing
backups are an early ransomware-resilience signal, and PPDM security alerts (failed logins, retention lock changes) belong in
the SIEM.

## What you can do with it

- Alert on failed or partially failed backups before you need a restore.
- Monitor PowerProtect security alerts such as repeated failed logins.
- Report protection activity per asset, host and policy.

## Data streams

- **`activity`**: Protection, restore, replication and system jobs with their result.
- **`alert`**: System, protection and security alerts.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In PPDM go to **Administration > Users** and create a local user with the **User** (read-only) role.
2. Enter the PPDM URL (port 8443), user name and password.
3. PPDM ships a self-signed certificate: add your CA under **SSL Configuration** (`certificate_authorities`), or for a lab only set `verification_mode: none`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Dell PowerProtect Data Manager** and select it.
3. Click **Add Dell PowerProtect Data Manager**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Activities

Protection, restore, replication and system jobs with their result.

{{event "activity"}}

{{fields "activity"}}

### Alerts

System, protection and security alerts.

{{event "alert"}}

{{fields "alert"}}
