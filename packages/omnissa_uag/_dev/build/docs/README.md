# Omnissa Unified Access Gateway Integration

The Omnissa Unified Access Gateway integration receives the syslog messages of [Unified Access Gateway](https://docs.omnissa.com/bundle/UnifiedAccessGatewayDeployandConfigureV2312/page/SyslogFormatsandEvents.html) (UAG, formerly VMware): the sign-ins and changes of the administrators, the sign-ins and sessions of Horizon users, the state of the services, and the SSH and console sign-ins of the appliance.

## What you can do with it

- Find password attacks on the Horizon users and on the administration page.
- Follow a remote session: address, user, desktop and end of the session.
- Alert when somebody changes the configuration of the gateway or signs in as root.

## Data streams

- **`log`**: Administration audit, Edge Service Manager and system messages.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Omnissa Unified Access Gateway 2312, whose documented messages are the test samples. Earlier VMware versions document the same format.

## Setup

1. Sign in to the administration page of Unified Access Gateway (port 9443) and open **Advanced Settings > System Configuration**.
2. In **Syslog Server Settings**, add a server: select **All Events**, enter the protocol and the address of Elastic Agent with the port of this integration (9032 by default).
3. Turn on **Syslog Include System Messages** to receive the SSH and console sign-ins too.
4. Save, and repeat on each appliance.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Omnissa Unified Access Gateway** and select it.
3. Click **Add Omnissa Unified Access Gateway**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- The messages have no year and no time zone. The integration reads the time as UTC, which is the time of the appliance by default.
- The user name is empty until the user signs in: use `omnissa_uag.log.session_id` to follow a session.
- The messages of Secure Email Gateway and Workspace ONE Tunnel have other formats, and only their text is kept.

## Reference

### Logs

Administration audit, Edge Service Manager and system messages.

{{event "log"}}

{{fields "log"}}
