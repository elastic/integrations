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

An example event for `cdr` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "cisco_cucm": {
        "cdr": {
            "authorization_level": 0,
            "call_secured_status": 0,
            "calling_party_number": "+12025550101",
            "connected_at": "2026-12-01T10:00:10.000Z",
            "dest_cause_location": 0,
            "dest_cause_value": 0,
            "dest_device_name": "SEP001122334455",
            "dest_leg_identifier": 36951967,
            "dest_node_id": 2,
            "duration": 776,
            "final_called_party_number": "2001",
            "global_call_id_call_id": 28377,
            "global_call_id_call_manager_id": 2,
            "global_call_id_cluster_id": "StandAloneCluster",
            "incoming_protocol_id": 1,
            "join_on_behalf_of": 0,
            "last_redirect_redirect_reason": 0,
            "mobile_call_type": 0,
            "orig_called_party_redirect_reason": 0,
            "orig_cause_location": 0,
            "orig_cause_value": 16,
            "orig_device_name": "CUBE",
            "orig_leg_call_identifier": 36951964,
            "orig_node_id": 2,
            "original_called_party_number": "2001",
            "outgoing_protocol_id": 0,
            "total_wait_time_in_queue": 0,
            "was_call_queued": 0
        }
    },
    "data_stream": {
        "dataset": "cisco_cucm.cdr",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "ip": "192.168.10.21",
        "port": 23320,
        "user": {
            "name": "jdoe"
        }
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "snapshot": false,
        "version": "9.4.0"
    },
    "event": {
        "action": "call",
        "category": [
            "network"
        ],
        "dataset": "cisco_cucm.cdr",
        "end": "2026-12-01T10:13:06.000Z",
        "id": "dbfc3109-c95c-4a46-96fe-d94d89e20cde",
        "kind": "event",
        "module": "cisco_cucm",
        "outcome": "success",
        "start": "2026-12-01T10:00:00.000Z",
        "type": [
            "connection",
            "end"
        ]
    },
    "input": {
        "type": "filestream"
    },
    "related": {
        "ip": [
            "203.0.113.10",
            "192.168.10.21"
        ],
        "user": [
            "jdoe"
        ]
    },
    "source": {
        "ip": "203.0.113.10",
        "port": 23618
    },
    "tags": [
        "cisco_cucm-cdr"
    ]
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| cisco_cucm.cdr.auth_code_description | Name of the forced authorization code that the caller used. | keyword |
| cisco_cucm.cdr.authorization_level | Authorization level as reported by Cisco. | long |
| cisco_cucm.cdr.call_secured_status | 0 not secured, 1 authenticated, 2 encrypted. | long |
| cisco_cucm.cdr.calling_party_number | Number of the caller. | keyword |
| cisco_cucm.cdr.connected_at | Time when the call was answered. | date |
| cisco_cucm.cdr.dest_cause_location | Dest cause location as reported by Cisco. | long |
| cisco_cucm.cdr.dest_cause_value | Q.850 cause, when the called party ended the call. | long |
| cisco_cucm.cdr.dest_device_name | Device of the called party. | keyword |
| cisco_cucm.cdr.dest_leg_identifier | Dest leg identifier as reported by Cisco. | long |
| cisco_cucm.cdr.dest_node_id | Dest node id as reported by Cisco. | keyword |
| cisco_cucm.cdr.duration | Time between the connection and the end of the call, in seconds. | long |
| cisco_cucm.cdr.final_called_party_number | Number that received the call, after the forwards. | keyword |
| cisco_cucm.cdr.final_called_party_number_partition | Final called party number partition as reported by Cisco. | keyword |
| cisco_cucm.cdr.global_call_id_call_id | Global call id call id as reported by Cisco. | keyword |
| cisco_cucm.cdr.global_call_id_call_manager_id | Global call id call manager id as reported by Cisco. | keyword |
| cisco_cucm.cdr.global_call_id_cluster_id | Global call id cluster id as reported by Cisco. | keyword |
| cisco_cucm.cdr.incoming_protocol_id | Incoming protocol id as reported by Cisco. | keyword |
| cisco_cucm.cdr.join_on_behalf_of | Join on behalf of as reported by Cisco. | long |
| cisco_cucm.cdr.last_redirect_dn | Last number that forwarded the call. | keyword |
| cisco_cucm.cdr.last_redirect_redirect_reason | Last redirect redirect reason as reported by Cisco. | long |
| cisco_cucm.cdr.mobile_call_type | Mobile call type as reported by Cisco. | long |
| cisco_cucm.cdr.orig_called_party_redirect_reason | Orig called party redirect reason as reported by Cisco. | long |
| cisco_cucm.cdr.orig_cause_location | Orig cause location as reported by Cisco. | long |
| cisco_cucm.cdr.orig_cause_value | Q.850 cause, when the caller ended the call. | long |
| cisco_cucm.cdr.orig_device_name | Device of the caller. | keyword |
| cisco_cucm.cdr.orig_leg_call_identifier | Orig leg call identifier as reported by Cisco. | long |
| cisco_cucm.cdr.orig_node_id | Orig node id as reported by Cisco. | keyword |
| cisco_cucm.cdr.original_called_party_number | Number that the caller dialed, after the translation by the server. | keyword |
| cisco_cucm.cdr.outgoing_protocol_id | Outgoing protocol id as reported by Cisco. | keyword |
| cisco_cucm.cdr.outpulsed_called_party_number | Number that the gateway sent. | keyword |
| cisco_cucm.cdr.total_wait_time_in_queue | Total wait time in queue as reported by Cisco. | long |
| cisco_cucm.cdr.was_call_queued | Was call queued as reported by Cisco. | long |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.file.device_id | ID of the device containing the filesystem where the file resides. | keyword |
| log.file.fingerprint | The SHA-256 fingerprint that identifies the file. | keyword |
| log.file.inode | Inode number of the log file. | keyword |
| log.offset | Log offset. | long |

