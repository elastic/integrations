# Linode Integration

The Linode integration collects the **audit log** of a Linode (Akamai Cloud) account: access tokens, users, two-factor settings, firewalls, servers, volumes and domains, from the [Akamai API](https://techdocs.akamai.com/linode-api/reference/get-events). The sign-ins to the console are in another endpoint that this version does not read.

## What you can do with it

- Alert on new access tokens and on two-factor turned off.
- See who changed or turned off a firewall.
- Detect a burst of deleted servers or volumes.

## Data streams

- **`event`**: Account events of a Linode (Akamai Cloud) account: access tokens, users, two-factor settings, firewalls, servers, volumes and domains.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Akamai Cloud Manager, open **API Tokens** in your profile and create a personal access token.
2. Give it read access to **Events** only, and choose an expiry date. The user must be able to see the events of the whole account.
3. Paste the token in the field below.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Linode** and select it.
3. Click **Add Linode**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- Linode keeps the events for 90 days and does not give an IP address.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Account events

Account events of a Linode (Akamai Cloud) account: access tokens, users, two-factor settings, firewalls, servers, volumes and domains.

{{event "event"}}

{{fields "event"}}
