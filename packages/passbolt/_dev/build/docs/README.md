# Passbolt Integration

The Passbolt integration collects the **action logs** of a self-hosted Passbolt server: password access, creation, update, deletion and sharing, sign-ins and other API calls. It reads the file that Passbolt writes when [action log forwarding](https://www.passbolt.com/docs/hosting/maintenance/diagnostics/forward-action-logs/) is turned on. Secrets are never part of these logs.

## What you can do with it

- See who opened which password entry, and when.
- Detect one account that opens many passwords in a short time.
- Audit deletions and shares of password entries.

## Data streams

- **`action`**: Actions of the users on the Passbolt server.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Passbolt CE and Pro, version 3.12.0 or later. Version 5.0.0 or later is recommended: its username strategy writes readable user and action names. The default and username strategies, and both the default and JSON line formats, are supported.

## Setup

1. On the Passbolt server set `LOG_ACTION_LOGS_ON_FILE_ENABLED=true`.
2. Recommended: set the JSON line format with `LOG_ACTION_LOGS_ON_FILE_FORMATTER=Cake\Log\Formatter\JsonFormatter`, and choose the username strategy as described in the Passbolt documentation.
3. Restart Passbolt. The file is `/var/log/passbolt/action-logs.log` by default. In a container, mount a volume on `/var/log/passbolt`.
4. Install Elastic Agent on the host that has the file.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Passbolt** and select it.
3. Click **Add Passbolt**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Passbolt does not record the client address or the user agent in its action logs. Collect the access log of the web server too, and compare on time and path.
- With the username strategy Passbolt only writes a short list of actions: password access, add, update, delete and share, sign-in and sign-out.
- Times without a time zone come from the username strategy. Set **Timezone Offset** if the Passbolt server does not use UTC.

## Reference

### Action logs

Actions of the users on the Passbolt server.

{{event "action"}}

{{fields "action"}}
