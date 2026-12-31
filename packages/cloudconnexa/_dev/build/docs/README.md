# OpenVPN CloudConnexa Integration

The OpenVPN CloudConnexa integration collects the **audit log** of an OpenVPN CloudConnexa network: changes to users, groups, networks, access rules and settings, from the [CloudConnexa API](https://openvpn.net/cloud-docs/developer/cloudconnexa-api.html). It reads the audit log of the administration, not the traffic of the connected devices.

## What you can do with it

- See who changed an access group or an access rule.
- Audit new users, networks and connectors.
- Find changes made from an unusual address.

## Data streams

- **`audit`**: Audit log of an OpenVPN CloudConnexa network: changes to users, groups, networks, access rules and settings.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the CloudConnexa administration portal, open **API & Logs > API** and click **Create Credentials**.
2. Give them read-only access and choose their lifetime.
3. Copy the client ID and the secret, and the URL of your API: `https://<cloud_id>.api.openvpn.com`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **OpenVPN CloudConnexa** and select it.
3. Click **Add OpenVPN CloudConnexa**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- The credentials have a lifetime. When they expire, create new ones.
- CloudConnexa gives only the days that your plan keeps. A longer initial interval is refused.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of an OpenVPN CloudConnexa network: changes to users, groups, networks, access rules and settings.

{{event "audit"}}

{{fields "audit"}}
