# Netwrix Threat Manager Integration

The Netwrix Threat Manager integration receives the **threats** detected by
[Netwrix Threat Manager](https://docs.netwrix.com/docs/threatmanager/3_2/administration/configuration/integrations/siem) (formerly
StealthDEFEND) in Active Directory and on file servers: ransomware behaviour, Golden Ticket and Kerberoasting, abnormal sign-ins,
privilege escalation, mass deletions and more. Threat Manager sends them over syslog with its built-in **CEF template**; the package
parses the CEF header and extensions, keeps the labelled custom fields (threat ID, definition, event count, process) and maps users,
hosts, files and addresses to ECS so the threats can be correlated with Windows, identity and endpoint data.

## What you can do with it

- Bring ransomware, Golden Ticket and abnormal sign-in detections into Elastic Security.
- Pivot from a threat to the user, domain controller or file server involved.
- Prioritise threats by severity and event count.

## Data streams

- **`threat`**: Threats detected by Netwrix Threat Manager.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Netwrix Threat Manager 3.x with the **CEF template** (or **ISO CEF**, **Raw CEF**, **CEF rsyslog** templates).

## Setup

1. In Threat Manager go to **Configuration > Integrations > SIEM** and add a SIEM integration.
2. Enter the address and port of your Elastic Agent (default 9023), select **TCP** or **UDP** and the **CEF template**.
3. Add the integration as a response action to the threat types you want to forward (or to all threats).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Netwrix Threat Manager** and select it.
3. Click **Add Netwrix Threat Manager**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Threats

Threats detected by Netwrix Threat Manager.

{{event "threat"}}

{{fields "threat"}}
