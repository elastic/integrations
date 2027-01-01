# NetBird Integration

The NetBird integration collects the **audit events** of a NetBird network (users, peers, setup keys, policies, routes, groups) and its **network traffic events** (which peer reached which resource, and what was blocked) from the [NetBird API](https://docs.netbird.io/api/resources/events).

## What you can do with it

- See which user and device reached a server, and which policy allowed it.
- Detect blocked connection attempts between peers.
- Audit new setup keys, access tokens, routes and policies.

## Data streams

- **`audit`**: Changes and sign-ins in the NetBird account.
- **`traffic`**: Connections between peers and resources, summed up by NetBird over a time window. NetBird Cloud only.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Audit events work with NetBird Cloud and self-hosted servers. The network traffic endpoint is marked by NetBird as available in NetBird Cloud only, and traffic events must be enabled in the account: disable that data stream on a self-hosted server.

## Setup

1. In the NetBird dashboard open **Team > Service Users** and create a service user that can read activity events.
2. Create an access token for this service user and copy it.
3. Fill in the URL of the management API and the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **NetBird** and select it.
3. Click **Add NetBird**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- The audit endpoint returns the last 10,000 events and has no date filter. On a very active account keep the interval short, so that no more than 10,000 events happen between two runs.
- Traffic events that arrive late are read again for 10 minutes; events that were already collected are dropped by their fingerprint.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Changes and sign-ins in the NetBird account.

{{event "audit"}}

{{fields "audit"}}

### Network traffic events

Connections between peers and resources, summed up by NetBird over a time window. NetBird Cloud only.

{{event "traffic"}}

{{fields "traffic"}}
