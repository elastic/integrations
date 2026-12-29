# Cisco Unified Communications Manager Integration

The Cisco Unified Communications Manager integration collects the **call detail records** (CDR) of Cisco Unified CM (CallManager): who called which number, when, how long, from which phone and address, and why the call ended. Use it to find toll fraud, call forwarding abuse and unusual calls.

## What you can do with it

- Find toll fraud: many or long calls to international or premium numbers, or calls at night.
- See the phones that forward calls outside the company.
- Search the calls of one number, one phone or one address during an investigation.

## Data streams

- **`cdr`**: One record for each call, or for each part of a transferred call.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Cisco Unified CM 12.5 or later. Cisco documents the order of the 133 columns of the CDR file. If a newer version adds columns at the end, the integration ignores them. The authorization code of a call is removed.

## Setup

1. In **Cisco Unified CM Administration > System > Service Parameters**, set **CDR Enabled Flag** to **True** on each server that runs the CallManager service.
2. Prepare a server with SFTP and Elastic Agent, and a folder for the files.
3. In **Cisco Unified Serviceability > Tools > CDR Management**, add this server as a **Billing Application Server** with the SFTP protocol and the path of the folder.
4. Add the integration to the policy of this Elastic Agent. The default path is `/var/log/cisco_cucm/cdr_*`.
5. Delete the old files with a job on the server: the integration does not remove them.

The call quality records (`cmr_*`) are not collected.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Cisco Unified Communications Manager** and select it.
3. Click **Add Cisco Unified Communications Manager**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- No document: check that the folder has files whose name starts with `cdr_`, and that Elastic Agent can read them.
- A call has several records when it is transferred or put in conference. They have the same `global_call_id_call_id`.
- `event.outcome` is `failure` for a call that nobody answered.
- Cause codes follow Q.850: 16 is a normal end, 17 busy, 21 rejected.

## Reference

### Call detail records

One record for each call, or for each part of a transferred call.

{{event "cdr"}}

{{fields "cdr"}}
