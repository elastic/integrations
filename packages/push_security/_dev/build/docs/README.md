# Push Security Integration

The Push Security integration receives the [webhooks](https://developer.pushsecurity.com/webhooks-v1) of the Push Security browser security platform:

- **Detections**: phishing, stolen credentials, malware delivery, malicious browser extensions, blocked URLs and custom detections.
- **Controls**: warnings and blocks shown to users, for example on a phishing page or a file upload.
- **Activity**: sign-ins, file downloads and uploads, and messages to AI assistants.
- **Audit**: actions of the administrators of Push Security.
- **Entities**: accounts, applications, browsers, extensions, employees and findings that appear or change.

## What you can do with it

- Alert when a user meets a phishing page or a malicious browser extension.
- Find sign-ins that use a weak or leaked password.
- Correlate a stolen session with the sign-ins of your identity provider.

## Data streams

- **`event`**: Detections, controls, activity, audit events and entities sent by Push Security.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Version 1 of the Push Security webhooks.

## Setup

1. Choose the listen address, the port and the URL path of this integration, and make them reachable from the [addresses of Push Security](https://developer.pushsecurity.com/webhooks-v1) over HTTPS. Set the TLS settings, or use a reverse proxy.
2. Choose a long random token and set **Secret value** to `Bearer <token>`.
3. In the Push administration console go to **Settings > Webhooks**, add a webhook with the URL `https://<agent-host>:<port>/<path>` and select the events to receive.
4. In the same place add the custom header `Authorization` with the value `Bearer <token>`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Push Security** and select it.
3. Click **Add Push Security**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Push Security signs its webhooks in the `X-Signature` header. The signature also covers a time stamp, which the Elastic Agent cannot check, so this integration checks a secret header instead. Always set it.
- Some events hold private content, for example the text sent to an AI assistant or pasted in a page. Do not select these events in Push Security if you do not want to store them, and limit who can read the data stream.
- Push Security sends an event again when it gets no answer. These copies get the same document ID.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Events

Detections, controls, activity, audit events and entities sent by Push Security.

{{event "event"}}

{{fields "event"}}
