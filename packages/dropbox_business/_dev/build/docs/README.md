# Dropbox Business Integration

The Dropbox Business integration collects the **team events** of a Dropbox team: sign-ins, file operations, sharing, members, devices, apps and policies, from the [Dropbox Business API](https://www.dropbox.com/developers/documentation/http/teams#team_log-get_events).

## What you can do with it

- Detect failed sign-ins and sign-ins from unusual countries.
- Find who shared a file outside the team.
- Audit changes to administrator roles, devices and linked apps.

## Data streams

- **`event`**: Events of the Dropbox team.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the [Dropbox App Console](https://www.dropbox.com/developers/apps) create an app with **Scoped access** and **Full Dropbox**.
2. In **Permissions**, select the team scope `events.read` and submit.
3. As a team administrator, open `https://www.dropbox.com/oauth2/authorize?client_id=<APP_KEY>&response_type=code&token_access_type=offline` and accept.
4. Exchange the code for a refresh token, as described in the [OAuth guide](https://developers.dropbox.com/oauth-guide).
5. Fill in the app key as the client ID, the app secret as the client secret, and the refresh token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Dropbox Business** and select it.
3. Click **Add Dropbox Business**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An error on `/oauth2/token` means that the app key, the app secret or the refresh token is wrong or revoked.
- `missing_scope`: the app does not have the `events.read` scope. Add it, then create a new refresh token.
- Dropbox can add some events to the log a few minutes late.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Team events

Events of the Dropbox team.

{{event "event"}}

{{fields "event"}}
