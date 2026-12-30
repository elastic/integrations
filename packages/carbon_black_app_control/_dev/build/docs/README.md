# Carbon Black App Control Integration

The Carbon Black App Control integration collects the **events** of a Carbon Black App Control server (formerly CB Protection and Bit9): blocked files, new files, policy changes, agent state and console sign-ins. It uses the [App Control REST API](https://developer.carbonblack.com/reference/enterprise-protection/8.0/rest-api/).

## What you can do with it

- Follow the files that App Control blocked, with the user, the host and the parent process.
- Spot new files that appear on the network and the installer that brought them.
- Audit policy changes and console sign-ins on the App Control server.

## Data streams

- **`event`**: Events of the App Control server and its agents.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

This integration uses version 1 of the App Control REST API, documented for App Control 8.0 and later. The Elastic Agent must be able to reach the App Control server over HTTPS. It does not cover Carbon Black Cloud or Carbon Black EDR, which have their own integrations.

## Setup

1. In the App Control console, create a user for Elastic with the **View events** permission. Add **View process command lines** if you want the command lines.
2. Generate an API token for this user and copy it.
3. Fill in the URL of the server and the token. If the server has a self-signed certificate, add its authority in the SSL configuration.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Carbon Black App Control** and select it.
3. Click **Add Carbon Black App Control**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An error 401 means that the token is wrong or that the user does not have the **View events** permission.
- The integration reads events in the order of their `id`. On the first run it goes back by the initial interval, then it continues after the last event read.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Events

Events of the App Control server and its agents.

{{event "event"}}

{{fields "event"}}
