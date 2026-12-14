# Material Security Integration

The Material Security integration receives the events that Material pushes through an **event subscription**
(webhook) — the delivery method Material documents for SIEMs:

- **Issue Change**: phishing, account takeover, malware and data-loss detections (issues) when they are created or change status,
  with severity, the affected account and the remediation applied to messages.
- **Audit Log Updated**: administrator and analyst activity in Material (sign-ins, remediations, sensitivity and configuration changes,
  role and API changes), with actor, target and before/after values.

The deprecated *New Case Created* event is not supported (Material recommends Issue Change and Audit Log Updated instead).

## What you can do with it

- Alert on phishing, account takeover and data-loss detections in Google Workspace and Microsoft 365.
- Audit analyst remediations (quarantine, account lockdown) and admin changes.
- Correlate email detections with identity and endpoint data.

## Data streams

- **`event`**: Issue changes and audit logs pushed by Material Security.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Material Security event subscriptions (webhook) with the `Issue Change` and `Audit Log Updated` events.

## Setup

1. Expose the Elastic Agent HTTP endpoint (listen address, port and URL path of this integration) over HTTPS — configure the TLS
   settings, or put it behind a reverse proxy.
2. Choose a long random token and set **Secret value** to `Bearer <token>`.
3. In Material go to **Integrations > SIEM**, create an event subscription pointing to `https://<agent-host>:<port>/<path>` with the
   header `Authorization: Bearer <token>`, and subscribe to **Issue Change** and **Audit Log Updated**.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Material Security** and select it.
3. Click **Add Material Security**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Events

Issue changes and audit logs pushed by Material Security.

{{event "event"}}

{{fields "event"}}
