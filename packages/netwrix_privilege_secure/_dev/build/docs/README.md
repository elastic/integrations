# Netwrix Privilege Secure Integration

The Netwrix Privilege Secure integration receives the events that
[Netwrix Privilege Secure](https://docs.netwrix.com/docs/privilegesecure/26_03/admin/configuration/siemserver) (for Access Management)
sends to a **SIEM server** with its built-in **CEF template**: just-in-time activity sessions (start and end, with the ephemeral account,
the target resource and the policy), console logins and failures, credential rotations and configuration changes. In a zero standing
privilege model these events are the authoritative record of who held which admin rights, on which server and when; in Elastic they can
be joined with the Windows and network events produced during the session.

## What you can do with it

- Know who held which admin rights, on which server and when (just-in-time sessions).
- Correlate privileged sessions with the Windows and network events they produced.
- Alert on PAM login failures and unexpected credential rotations.

## Data streams

- **`event`**: Netwrix Privilege Secure events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Netwrix Privilege Secure 4.x / 25.x / 26.x with the built-in **CEF** SIEM template.

## Setup

1. In Privilege Secure go to **Configuration > SIEM > SIEM Servers** and add a server.
2. Enter the address and port of your Elastic Agent (default 9024), the **TCP** or **UDP** server type and select the **CEF** template.
3. If TLS is required, configure the TCP input of this integration with a certificate (`tcp_options`).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Netwrix Privilege Secure** and select it.
3. Click **Add Netwrix Privilege Secure**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Events

Netwrix Privilege Secure events.

{{event "event"}}

{{fields "event"}}
