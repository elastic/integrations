# Proxmox VE Integration

The Proxmox VE integration collects cluster tasks (backups, VM start/stop/migrate, restores...) and the cluster log
(authentication, task start and errors) from the [Proxmox VE API](https://pve.proxmox.com/pve-docs/api-viewer/). It covers a gap
for many teams moving from VMware: who did what on the hypervisors, failed logins and failed backups.

## What you can do with it

- Audit who started, stopped, migrated or backed up virtual machines.
- Detect failed logins on the Proxmox VE API and web UI.
- Alert on failed backup tasks.

## Data streams

- **`task`**: Recent cluster tasks with their user, node and result.
- **`log`**: Cluster log entries (authentication, task start, errors).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Proxmox web UI go to **Datacenter > Permissions > Users** and create `elastic@pve` (realm Proxmox VE).
2. Give it the **PVEAuditor** role on `/` (**Datacenter > Permissions > Add > User Permission**).
3. Under **API Tokens** add a token for `elastic@pve` (for example `agent`), keep **Privilege Separation** checked and grant the token **PVEAuditor** on `/` as well.
4. Copy the token ID (`elastic@pve!agent`) and secret.
5. Proxmox uses a self-signed certificate by default: add the cluster CA (`/etc/pve/pve-root-ca.pem`) under **SSL Configuration**.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Proxmox VE** and select it.
3. Click **Add Proxmox VE**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Tasks

Recent cluster tasks with their user, node and result.

{{event "task"}}

{{fields "task"}}

### Cluster log

Cluster log entries (authentication, task start, errors).

{{event "log"}}

{{fields "log"}}
