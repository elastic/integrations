# Microsoft Hyper-V Integration

The Microsoft Hyper-V integration collects the Hyper-V Virtual Machine Management Service (VMMS) and Worker admin event
channels from Hyper-V hosts: VM start, stop and shutdown, unexpected resets and device or configuration failures. The generic
Windows integration does not parse these channels (see elastic/integrations#16336).

## What you can do with it

- Track virtual machine starts, stops and shutdowns per host.
- Detect unexpected guest resets and device or power-on failures.
- Correlate VM lifecycle events with application incidents.

## Data streams

- **`vmms`**: Virtual Machine Management Service admin events (VM lifecycle, configuration).
- **`worker`**: Worker process admin events (guest resets, device and power-on failures).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Install Elastic Agent on each Hyper-V host (or on a Windows Event Collector receiving these channels) and add the integration.
The channels collected are `Microsoft-Windows-Hyper-V-VMMS-Admin` and `Microsoft-Windows-Hyper-V-Worker-Admin`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Microsoft Hyper-V** and select it.
3. Click **Add Microsoft Hyper-V**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### VMMS events

Virtual Machine Management Service admin events (VM lifecycle, configuration).

An example event for `vmms` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "hyperv.vmms",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "snapshot": false,
        "version": "9.1.0"
    },
    "event": {
        "action": "vm-started",
        "category": [
            "host"
        ],
        "code": "18500",
        "created": "2026-12-01T10:00:00.000Z",
        "dataset": "hyperv.vmms",
        "kind": "event",
        "module": "hyperv",
        "provider": "Microsoft-Windows-Hyper-V-VMMS",
        "type": [
            "info",
            "start"
        ]
    },
    "host": {
        "name": "HV01"
    },
    "hyperv": {
        "vmms": {
            "vm_id": "1F2E3D4C-5B6A-4978-8695-A4B3C2D1E0F9",
            "vm_name": "vm-web-01"
        }
    },
    "input": {
        "type": "winlog"
    },
    "log": {
        "level": "information"
    },
    "message": "'vm-web-01' started successfully. (Virtual machine ID 1F2E3D4C-5B6A-4978-8695-A4B3C2D1E0F9)",
    "related": {
        "hosts": [
            "vm-web-01"
        ]
    },
    "tags": [
        "hyperv-vmms"
    ],
    "winlog": {
        "api": "wineventlog",
        "channel": "Microsoft-Windows-Hyper-V-VMMS-Admin",
        "computer_name": "HV01.corp.example",
        "event_data": {
            "VmId": "1F2E3D4C-5B6A-4978-8695-A4B3C2D1E0F9",
            "VmName": "vm-web-01"
        },
        "event_id": "18500",
        "opcode": "Info",
        "process": {
            "pid": 2800,
            "thread": {
                "id": 5120
            }
        },
        "provider_name": "Microsoft-Windows-Hyper-V-VMMS",
        "record_id": "1500",
        "user": {
            "domain": "NT AUTHORITY",
            "identifier": "S-1-5-18",
            "name": "SYSTEM",
            "type": "Well Known Group"
        }
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| hyperv.vmms.vm_id | ID of the Hyper-V virtual machine. | keyword |
| hyperv.vmms.vm_name | Name of the Hyper-V virtual machine. | keyword |
| input.type | Type of filebeat input. | keyword |
| winlog.activity_id | A globally unique identifier that identifies the current activity. The events that are published with this identifier are part of the same activity.  | keyword |
| winlog.api | The event log API type used to read the record. The possible values are "wineventlog" for the Windows Event Log API or "eventlogging" for the Event Logging API. The Event Logging API was designed for Windows Server 2003 or Windows 2000 operating systems. In Windows Vista, the event logging infrastructure was redesigned. On Windows Vista or later operating systems, the Windows Event Log API is used. Winlogbeat automatically detects which API to use for reading event logs.  | keyword |
| winlog.channel | The name of the channel from which this record was read. This value is one of the names from the `event_logs` collection in the configuration.  | keyword |
| winlog.computer_name | The name of the computer that generated the record. When using Windows event forwarding, this name can differ from `agent.hostname`.  | keyword |
| winlog.event_data | The event-specific data. This field is mutually exclusive with `user_data`. If you are capturing event data on versions prior to Windows Vista, the parameters in `event_data` are named `param1`, `param2`, and so on, because event log parameters are unnamed in earlier versions of Windows.  | object |
| winlog.event_data.AS_security_intelligence_creation_time |  | date |
| winlog.event_data.AS_security_intelligence_version |  | keyword |
| winlog.event_data.AV_security_intelligence_creation_time |  | date |
| winlog.event_data.AV_security_intelligence_version |  | keyword |
| winlog.event_data.Action_ID |  | keyword |
| winlog.event_data.Action_Name |  | keyword |
| winlog.event_data.Additional_Actions_ID |  | keyword |
| winlog.event_data.Additional_Actions_String |  | keyword |
| winlog.event_data.AuthenticationPackageName |  | keyword |
| winlog.event_data.BM_state |  | keyword |
| winlog.event_data.Binary |  | keyword |
| winlog.event_data.BitlockerUserInputTime |  | keyword |
| winlog.event_data.BootMode |  | keyword |
| winlog.event_data.BootType |  | keyword |
| winlog.event_data.BuildVersion |  | keyword |
| winlog.event_data.Category_ID |  | keyword |
| winlog.event_data.Category_Name |  | keyword |
| winlog.event_data.Company |  | keyword |
| winlog.event_data.CorruptionActionState |  | keyword |
| winlog.event_data.CreationUtcTime |  | keyword |
| winlog.event_data.Current_Engine_Version |  | keyword |
| winlog.event_data.Current_security_intelligence_Version |  | keyword |
| winlog.event_data.Description |  | keyword |
| winlog.event_data.Detail |  | keyword |
| winlog.event_data.Detection_ID |  | keyword |
| winlog.event_data.Detection_Time |  | date |
| winlog.event_data.Detection_User |  | keyword |
| winlog.event_data.DeviceName |  | keyword |
| winlog.event_data.DeviceNameLength |  | keyword |
| winlog.event_data.DeviceTime |  | keyword |
| winlog.event_data.DeviceVersionMajor |  | keyword |
| winlog.event_data.DeviceVersionMinor |  | keyword |
| winlog.event_data.Domain |  | keyword |
| winlog.event_data.DriveName |  | keyword |
| winlog.event_data.DriverName |  | keyword |
| winlog.event_data.DriverNameLength |  | keyword |
| winlog.event_data.DwordVal |  | keyword |
| winlog.event_data.Engine_Version |  | keyword |
| winlog.event_data.Engine_up-to-date |  | keyword |
| winlog.event_data.Engine_version |  | keyword |
| winlog.event_data.EntryCount |  | keyword |
| winlog.event_data.Error_Code |  | keyword |
| winlog.event_data.Error_Description |  | keyword |
| winlog.event_data.Execution_ID |  | keyword |
| winlog.event_data.Execution_Name |  | keyword |
| winlog.event_data.ExtraInfo |  | keyword |
| winlog.event_data.FWLink |  | keyword |
| winlog.event_data.FailureName |  | keyword |
| winlog.event_data.FailureNameLength |  | keyword |
| winlog.event_data.FileVersion |  | keyword |
| winlog.event_data.FinalStatus |  | keyword |
| winlog.event_data.Group |  | keyword |
| winlog.event_data.IOAV_state |  | keyword |
| winlog.event_data.IdleImplementation |  | keyword |
| winlog.event_data.IdleStateCount |  | keyword |
| winlog.event_data.ImpersonationLevel |  | keyword |
| winlog.event_data.IntegrityLevel |  | keyword |
| winlog.event_data.IpAddress |  | keyword |
| winlog.event_data.IpPort |  | keyword |
| winlog.event_data.KeyLength |  | keyword |
| winlog.event_data.LastBootGood |  | keyword |
| winlog.event_data.LastShutdownGood |  | keyword |
| winlog.event_data.Last_AS_security_intelligence_age |  | keyword |
| winlog.event_data.Last_AV_security_intelligence_age |  | keyword |
| winlog.event_data.Last_full_scan_age |  | keyword |
| winlog.event_data.Last_full_scan_end_time |  | date |
| winlog.event_data.Last_full_scan_source |  | keyword |
| winlog.event_data.Last_full_scan_start_time |  | date |
| winlog.event_data.Last_quick_scan_age |  | keyword |
| winlog.event_data.Last_quick_scan_end_time |  | date |
| winlog.event_data.Last_quick_scan_source |  | keyword |
| winlog.event_data.Last_quick_scan_start_time |  | date |
| winlog.event_data.Latest_engine_version |  | keyword |
| winlog.event_data.Latest_platform_version |  | keyword |
| winlog.event_data.LmPackageName |  | keyword |
| winlog.event_data.LogonGuid |  | keyword |
| winlog.event_data.LogonId |  | keyword |
| winlog.event_data.LogonProcessName |  | keyword |
| winlog.event_data.LogonType |  | keyword |
| winlog.event_data.MajorVersion |  | keyword |
| winlog.event_data.MaximumPerformancePercent |  | keyword |
| winlog.event_data.MemberName |  | keyword |
| winlog.event_data.MemberSid |  | keyword |
| winlog.event_data.MinimumPerformancePercent |  | keyword |
| winlog.event_data.MinimumThrottlePercent |  | keyword |
| winlog.event_data.MinorVersion |  | keyword |
| winlog.event_data.NRI_engine_version |  | keyword |
| winlog.event_data.NRI_security_intelligence_version |  | keyword |
| winlog.event_data.NewProcessId |  | keyword |
| winlog.event_data.NewProcessName |  | keyword |
| winlog.event_data.NewSchemeGuid |  | keyword |
| winlog.event_data.NewTime |  | keyword |
| winlog.event_data.NominalFrequency |  | keyword |
| winlog.event_data.Number |  | keyword |
| winlog.event_data.OA_state |  | keyword |
| winlog.event_data.OldSchemeGuid |  | keyword |
| winlog.event_data.OldTime |  | keyword |
| winlog.event_data.Origin_ID |  | keyword |
| winlog.event_data.Origin_Name |  | keyword |
| winlog.event_data.OriginalFileName |  | keyword |
| winlog.event_data.Path |  | keyword |
| winlog.event_data.PerformanceImplementation |  | keyword |
| winlog.event_data.Platform_up-to-date |  | keyword |
| winlog.event_data.Platform_version |  | keyword |
| winlog.event_data.Post_Clean_Status |  | keyword |
| winlog.event_data.Pre_Execution_Status |  | keyword |
| winlog.event_data.PreviousCreationUtcTime |  | keyword |
| winlog.event_data.PreviousTime |  | keyword |
| winlog.event_data.Previous_Engine_Version |  | keyword |
| winlog.event_data.Previous_security_intelligence_Version |  | keyword |
| winlog.event_data.PrivilegeList |  | keyword |
| winlog.event_data.ProcessId |  | keyword |
| winlog.event_data.ProcessName |  | keyword |
| winlog.event_data.ProcessPath |  | keyword |
| winlog.event_data.ProcessPid |  | keyword |
| winlog.event_data.Product |  | keyword |
| winlog.event_data.Product_Name |  | keyword |
| winlog.event_data.Product_Version |  | keyword |
| winlog.event_data.Product_status |  | keyword |
| winlog.event_data.PuaCount |  | keyword |
| winlog.event_data.PuaPolicyId |  | keyword |
| winlog.event_data.QfeVersion |  | keyword |
| winlog.event_data.RTP_state |  | keyword |
| winlog.event_data.Reason |  | keyword |
| winlog.event_data.Remediation_User |  | keyword |
| winlog.event_data.SID |  | keyword |
| winlog.event_data.Scan_ID |  | keyword |
| winlog.event_data.Scan_Parameters |  | keyword |
| winlog.event_data.Scan_Parameters_Index |  | keyword |
| winlog.event_data.Scan_Type |  | keyword |
| winlog.event_data.Scan_Type_Index |  | keyword |
| winlog.event_data.SchemaVersion |  | keyword |
| winlog.event_data.ScriptBlockText |  | keyword |
| winlog.event_data.Security_intelligence_Type |  | keyword |
| winlog.event_data.Security_intelligence_Type_Index |  | keyword |
| winlog.event_data.Security_intelligence_Version |  | keyword |
| winlog.event_data.Security_intelligence_version |  | keyword |
| winlog.event_data.ServiceName |  | keyword |
| winlog.event_data.ServiceVersion |  | keyword |
| winlog.event_data.Severity_ID |  | keyword |
| winlog.event_data.Severity_Name |  | keyword |
| winlog.event_data.ShutdownActionType |  | keyword |
| winlog.event_data.ShutdownEventCode |  | keyword |
| winlog.event_data.ShutdownReason |  | keyword |
| winlog.event_data.Signature |  | keyword |
| winlog.event_data.SignatureStatus |  | keyword |
| winlog.event_data.Signed |  | keyword |
| winlog.event_data.Source_ID |  | keyword |
| winlog.event_data.Source_Name |  | keyword |
| winlog.event_data.StartTime |  | keyword |
| winlog.event_data.State |  | keyword |
| winlog.event_data.Status |  | keyword |
| winlog.event_data.Status_Code |  | keyword |
| winlog.event_data.StopTime |  | keyword |
| winlog.event_data.SubjectDomainName |  | keyword |
| winlog.event_data.SubjectLogonId |  | keyword |
| winlog.event_data.SubjectUserName |  | keyword |
| winlog.event_data.SubjectUserSid |  | keyword |
| winlog.event_data.TSId |  | keyword |
| winlog.event_data.TargetDomainName |  | keyword |
| winlog.event_data.TargetInfo |  | keyword |
| winlog.event_data.TargetLogonGuid |  | keyword |
| winlog.event_data.TargetLogonId |  | keyword |
| winlog.event_data.TargetServerName |  | keyword |
| winlog.event_data.TargetUserName |  | keyword |
| winlog.event_data.TargetUserSid |  | keyword |
| winlog.event_data.TerminalSessionId |  | keyword |
| winlog.event_data.Threat_ID |  | keyword |
| winlog.event_data.Threat_Name |  | keyword |
| winlog.event_data.TokenElevationType |  | keyword |
| winlog.event_data.TransmittedServices |  | keyword |
| winlog.event_data.Type_ID |  | keyword |
| winlog.event_data.Type_Name |  | keyword |
| winlog.event_data.Update_Type |  | keyword |
| winlog.event_data.Update_Type_Index |  | keyword |
| winlog.event_data.User |  | keyword |
| winlog.event_data.UserSid |  | keyword |
| winlog.event_data.Version |  | keyword |
| winlog.event_data.Workstation |  | keyword |
| winlog.event_data.param1 |  | keyword |
| winlog.event_data.param2 |  | keyword |
| winlog.event_data.param3 |  | keyword |
| winlog.event_data.param4 |  | keyword |
| winlog.event_data.param5 |  | keyword |
| winlog.event_data.param6 |  | keyword |
| winlog.event_data.param7 |  | keyword |
| winlog.event_data.param8 |  | keyword |
| winlog.event_id | The event identifier. The value is specific to the source of the event.  | keyword |
| winlog.keywords | The keywords are used to classify an event.  | keyword |
| winlog.level | The level assigned to the event such as Information, Warning, or Critical.  | keyword |
| winlog.opcode | The opcode defined in the event. Task and opcode are typically used to identify the location in the application from where the event was logged.  | keyword |
| winlog.process.pid | The process ID (PID) of the process that generated/logged the event. This is often the event collector process and not necessarily the process that the event is about.  | long |
| winlog.process.thread.id |  | long |
| winlog.provider_guid | A globally unique identifier that identifies the provider that logged the event.  | keyword |
| winlog.provider_name | The source of the event log record (the application or service that logged the record).  | keyword |
| winlog.record_id | The record ID of the event log record. The first record written to an event log is record number 1, and other records are numbered sequentially. If the record number reaches the maximum value (2^32^ for the Event Logging API and 2^64^ for the Windows Event Log API), the next record number will be 0.  | keyword |
| winlog.related_activity_id | A globally unique identifier that identifies the activity to which control was transferred to. The related events would then have this identifier as their `activity_id` identifier.  | keyword |
| winlog.task | The task defined in the event. Task and opcode are typically used to identify the location in the application from where the event was logged. The category used by the Event Logging API (on pre Windows Vista operating systems) is written to this field.  | keyword |
| winlog.time_created | The time the event was created. | date |
| winlog.user.domain | The domain that the account associated with this event is a member of.  | keyword |
| winlog.user.identifier | The Windows security identifier (SID) of the account associated with this event. If Winlogbeat cannot resolve the SID to a name, then the `user.name`, `user.domain`, and `user.type` fields will be omitted from the event. If you discover Winlogbeat not resolving SIDs, review the log for clues as to what the problem may be.  | keyword |
| winlog.user.name | Name of the user associated with this event.  | keyword |
| winlog.user.type | The type of account associated with this event.  | keyword |
| winlog.user_data | The event specific data. This field is mutually exclusive with `event_data`.  | object |
| winlog.user_data.FileHash |  | keyword |
| winlog.user_data.FileHashLength |  | long |
| winlog.user_data.FilePath |  | keyword |
| winlog.user_data.FilePathLength |  | long |
| winlog.user_data.Fqbn |  | keyword |
| winlog.user_data.FqbnLength |  | long |
| winlog.user_data.FullFilePath |  | keyword |
| winlog.user_data.FullFilePathLength |  | long |
| winlog.user_data.PolicyName |  | keyword |
| winlog.user_data.PolicyNameLength |  | long |
| winlog.user_data.RuleId |  | keyword |
| winlog.user_data.RuleName |  | keyword |
| winlog.user_data.RuleNameLength |  | long |
| winlog.user_data.RuleSddl |  | keyword |
| winlog.user_data.RuleSddlLength |  | long |
| winlog.user_data.TargetLogonId |  | keyword |
| winlog.user_data.TargetProcessId |  | long |
| winlog.user_data.TargetUser |  | keyword |
| winlog.user_data.xml_name |  | keyword |
| winlog.version | The version number of the event's definition. | long |


### Worker events

Worker process admin events (guest resets, device and power-on failures).

An example event for `worker` looks as following:

```json
{
    "@timestamp": "2026-12-01T11:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "hyperv.worker",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "snapshot": false,
        "version": "9.1.0"
    },
    "event": {
        "category": [
            "host"
        ],
        "code": "18560",
        "created": "2026-12-01T11:00:00.000Z",
        "dataset": "hyperv.worker",
        "kind": "event",
        "module": "hyperv",
        "outcome": "failure",
        "provider": "Microsoft-Windows-Hyper-V-Worker",
        "type": [
            "info"
        ]
    },
    "host": {
        "name": "HV01"
    },
    "hyperv": {
        "worker": {
            "vm_id": "1F2E3D4C-5B6A-4978-8695-A4B3C2D1E0F9",
            "vm_name": "vm-db-01"
        }
    },
    "input": {
        "type": "winlog"
    },
    "log": {
        "level": "critical"
    },
    "message": "'vm-db-01' was reset because an unrecoverable error occurred within the virtual machine. (Virtual machine ID 1F2E3D4C-5B6A-4978-8695-A4B3C2D1E0F9)",
    "related": {
        "hosts": [
            "vm-db-01"
        ]
    },
    "tags": [
        "hyperv-worker"
    ],
    "winlog": {
        "api": "wineventlog",
        "channel": "Microsoft-Windows-Hyper-V-Worker-Admin",
        "computer_name": "HV01.corp.example",
        "event_data": {
            "VmId": "1F2E3D4C-5B6A-4978-8695-A4B3C2D1E0F9",
            "VmName": "vm-db-01"
        },
        "event_id": "18560",
        "opcode": "Info",
        "process": {
            "pid": 2800,
            "thread": {
                "id": 5120
            }
        },
        "provider_name": "Microsoft-Windows-Hyper-V-Worker",
        "record_id": "1560",
        "user": {
            "domain": "NT AUTHORITY",
            "identifier": "S-1-5-18",
            "name": "SYSTEM",
            "type": "Well Known Group"
        }
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| hyperv.worker.vm_id | ID of the Hyper-V virtual machine. | keyword |
| hyperv.worker.vm_name | Name of the Hyper-V virtual machine. | keyword |
| input.type | Type of filebeat input. | keyword |
| winlog.activity_id | A globally unique identifier that identifies the current activity. The events that are published with this identifier are part of the same activity.  | keyword |
| winlog.api | The event log API type used to read the record. The possible values are "wineventlog" for the Windows Event Log API or "eventlogging" for the Event Logging API. The Event Logging API was designed for Windows Server 2003 or Windows 2000 operating systems. In Windows Vista, the event logging infrastructure was redesigned. On Windows Vista or later operating systems, the Windows Event Log API is used. Winlogbeat automatically detects which API to use for reading event logs.  | keyword |
| winlog.channel | The name of the channel from which this record was read. This value is one of the names from the `event_logs` collection in the configuration.  | keyword |
| winlog.computer_name | The name of the computer that generated the record. When using Windows event forwarding, this name can differ from `agent.hostname`.  | keyword |
| winlog.event_data | The event-specific data. This field is mutually exclusive with `user_data`. If you are capturing event data on versions prior to Windows Vista, the parameters in `event_data` are named `param1`, `param2`, and so on, because event log parameters are unnamed in earlier versions of Windows.  | object |
| winlog.event_data.AS_security_intelligence_creation_time |  | date |
| winlog.event_data.AS_security_intelligence_version |  | keyword |
| winlog.event_data.AV_security_intelligence_creation_time |  | date |
| winlog.event_data.AV_security_intelligence_version |  | keyword |
| winlog.event_data.Action_ID |  | keyword |
| winlog.event_data.Action_Name |  | keyword |
| winlog.event_data.Additional_Actions_ID |  | keyword |
| winlog.event_data.Additional_Actions_String |  | keyword |
| winlog.event_data.AuthenticationPackageName |  | keyword |
| winlog.event_data.BM_state |  | keyword |
| winlog.event_data.Binary |  | keyword |
| winlog.event_data.BitlockerUserInputTime |  | keyword |
| winlog.event_data.BootMode |  | keyword |
| winlog.event_data.BootType |  | keyword |
| winlog.event_data.BuildVersion |  | keyword |
| winlog.event_data.Category_ID |  | keyword |
| winlog.event_data.Category_Name |  | keyword |
| winlog.event_data.Company |  | keyword |
| winlog.event_data.CorruptionActionState |  | keyword |
| winlog.event_data.CreationUtcTime |  | keyword |
| winlog.event_data.Current_Engine_Version |  | keyword |
| winlog.event_data.Current_security_intelligence_Version |  | keyword |
| winlog.event_data.Description |  | keyword |
| winlog.event_data.Detail |  | keyword |
| winlog.event_data.Detection_ID |  | keyword |
| winlog.event_data.Detection_Time |  | date |
| winlog.event_data.Detection_User |  | keyword |
| winlog.event_data.DeviceName |  | keyword |
| winlog.event_data.DeviceNameLength |  | keyword |
| winlog.event_data.DeviceTime |  | keyword |
| winlog.event_data.DeviceVersionMajor |  | keyword |
| winlog.event_data.DeviceVersionMinor |  | keyword |
| winlog.event_data.Domain |  | keyword |
| winlog.event_data.DriveName |  | keyword |
| winlog.event_data.DriverName |  | keyword |
| winlog.event_data.DriverNameLength |  | keyword |
| winlog.event_data.DwordVal |  | keyword |
| winlog.event_data.Engine_Version |  | keyword |
| winlog.event_data.Engine_up-to-date |  | keyword |
| winlog.event_data.Engine_version |  | keyword |
| winlog.event_data.EntryCount |  | keyword |
| winlog.event_data.Error_Code |  | keyword |
| winlog.event_data.Error_Description |  | keyword |
| winlog.event_data.Execution_ID |  | keyword |
| winlog.event_data.Execution_Name |  | keyword |
| winlog.event_data.ExtraInfo |  | keyword |
| winlog.event_data.FWLink |  | keyword |
| winlog.event_data.FailureName |  | keyword |
| winlog.event_data.FailureNameLength |  | keyword |
| winlog.event_data.FileVersion |  | keyword |
| winlog.event_data.FinalStatus |  | keyword |
| winlog.event_data.Group |  | keyword |
| winlog.event_data.IOAV_state |  | keyword |
| winlog.event_data.IdleImplementation |  | keyword |
| winlog.event_data.IdleStateCount |  | keyword |
| winlog.event_data.ImpersonationLevel |  | keyword |
| winlog.event_data.IntegrityLevel |  | keyword |
| winlog.event_data.IpAddress |  | keyword |
| winlog.event_data.IpPort |  | keyword |
| winlog.event_data.KeyLength |  | keyword |
| winlog.event_data.LastBootGood |  | keyword |
| winlog.event_data.LastShutdownGood |  | keyword |
| winlog.event_data.Last_AS_security_intelligence_age |  | keyword |
| winlog.event_data.Last_AV_security_intelligence_age |  | keyword |
| winlog.event_data.Last_full_scan_age |  | keyword |
| winlog.event_data.Last_full_scan_end_time |  | date |
| winlog.event_data.Last_full_scan_source |  | keyword |
| winlog.event_data.Last_full_scan_start_time |  | date |
| winlog.event_data.Last_quick_scan_age |  | keyword |
| winlog.event_data.Last_quick_scan_end_time |  | date |
| winlog.event_data.Last_quick_scan_source |  | keyword |
| winlog.event_data.Last_quick_scan_start_time |  | date |
| winlog.event_data.Latest_engine_version |  | keyword |
| winlog.event_data.Latest_platform_version |  | keyword |
| winlog.event_data.LmPackageName |  | keyword |
| winlog.event_data.LogonGuid |  | keyword |
| winlog.event_data.LogonId |  | keyword |
| winlog.event_data.LogonProcessName |  | keyword |
| winlog.event_data.LogonType |  | keyword |
| winlog.event_data.MajorVersion |  | keyword |
| winlog.event_data.MaximumPerformancePercent |  | keyword |
| winlog.event_data.MemberName |  | keyword |
| winlog.event_data.MemberSid |  | keyword |
| winlog.event_data.MinimumPerformancePercent |  | keyword |
| winlog.event_data.MinimumThrottlePercent |  | keyword |
| winlog.event_data.MinorVersion |  | keyword |
| winlog.event_data.NRI_engine_version |  | keyword |
| winlog.event_data.NRI_security_intelligence_version |  | keyword |
| winlog.event_data.NewProcessId |  | keyword |
| winlog.event_data.NewProcessName |  | keyword |
| winlog.event_data.NewSchemeGuid |  | keyword |
| winlog.event_data.NewTime |  | keyword |
| winlog.event_data.NominalFrequency |  | keyword |
| winlog.event_data.Number |  | keyword |
| winlog.event_data.OA_state |  | keyword |
| winlog.event_data.OldSchemeGuid |  | keyword |
| winlog.event_data.OldTime |  | keyword |
| winlog.event_data.Origin_ID |  | keyword |
| winlog.event_data.Origin_Name |  | keyword |
| winlog.event_data.OriginalFileName |  | keyword |
| winlog.event_data.Path |  | keyword |
| winlog.event_data.PerformanceImplementation |  | keyword |
| winlog.event_data.Platform_up-to-date |  | keyword |
| winlog.event_data.Platform_version |  | keyword |
| winlog.event_data.Post_Clean_Status |  | keyword |
| winlog.event_data.Pre_Execution_Status |  | keyword |
| winlog.event_data.PreviousCreationUtcTime |  | keyword |
| winlog.event_data.PreviousTime |  | keyword |
| winlog.event_data.Previous_Engine_Version |  | keyword |
| winlog.event_data.Previous_security_intelligence_Version |  | keyword |
| winlog.event_data.PrivilegeList |  | keyword |
| winlog.event_data.ProcessId |  | keyword |
| winlog.event_data.ProcessName |  | keyword |
| winlog.event_data.ProcessPath |  | keyword |
| winlog.event_data.ProcessPid |  | keyword |
| winlog.event_data.Product |  | keyword |
| winlog.event_data.Product_Name |  | keyword |
| winlog.event_data.Product_Version |  | keyword |
| winlog.event_data.Product_status |  | keyword |
| winlog.event_data.PuaCount |  | keyword |
| winlog.event_data.PuaPolicyId |  | keyword |
| winlog.event_data.QfeVersion |  | keyword |
| winlog.event_data.RTP_state |  | keyword |
| winlog.event_data.Reason |  | keyword |
| winlog.event_data.Remediation_User |  | keyword |
| winlog.event_data.SID |  | keyword |
| winlog.event_data.Scan_ID |  | keyword |
| winlog.event_data.Scan_Parameters |  | keyword |
| winlog.event_data.Scan_Parameters_Index |  | keyword |
| winlog.event_data.Scan_Type |  | keyword |
| winlog.event_data.Scan_Type_Index |  | keyword |
| winlog.event_data.SchemaVersion |  | keyword |
| winlog.event_data.ScriptBlockText |  | keyword |
| winlog.event_data.Security_intelligence_Type |  | keyword |
| winlog.event_data.Security_intelligence_Type_Index |  | keyword |
| winlog.event_data.Security_intelligence_Version |  | keyword |
| winlog.event_data.Security_intelligence_version |  | keyword |
| winlog.event_data.ServiceName |  | keyword |
| winlog.event_data.ServiceVersion |  | keyword |
| winlog.event_data.Severity_ID |  | keyword |
| winlog.event_data.Severity_Name |  | keyword |
| winlog.event_data.ShutdownActionType |  | keyword |
| winlog.event_data.ShutdownEventCode |  | keyword |
| winlog.event_data.ShutdownReason |  | keyword |
| winlog.event_data.Signature |  | keyword |
| winlog.event_data.SignatureStatus |  | keyword |
| winlog.event_data.Signed |  | keyword |
| winlog.event_data.Source_ID |  | keyword |
| winlog.event_data.Source_Name |  | keyword |
| winlog.event_data.StartTime |  | keyword |
| winlog.event_data.State |  | keyword |
| winlog.event_data.Status |  | keyword |
| winlog.event_data.Status_Code |  | keyword |
| winlog.event_data.StopTime |  | keyword |
| winlog.event_data.SubjectDomainName |  | keyword |
| winlog.event_data.SubjectLogonId |  | keyword |
| winlog.event_data.SubjectUserName |  | keyword |
| winlog.event_data.SubjectUserSid |  | keyword |
| winlog.event_data.TSId |  | keyword |
| winlog.event_data.TargetDomainName |  | keyword |
| winlog.event_data.TargetInfo |  | keyword |
| winlog.event_data.TargetLogonGuid |  | keyword |
| winlog.event_data.TargetLogonId |  | keyword |
| winlog.event_data.TargetServerName |  | keyword |
| winlog.event_data.TargetUserName |  | keyword |
| winlog.event_data.TargetUserSid |  | keyword |
| winlog.event_data.TerminalSessionId |  | keyword |
| winlog.event_data.Threat_ID |  | keyword |
| winlog.event_data.Threat_Name |  | keyword |
| winlog.event_data.TokenElevationType |  | keyword |
| winlog.event_data.TransmittedServices |  | keyword |
| winlog.event_data.Type_ID |  | keyword |
| winlog.event_data.Type_Name |  | keyword |
| winlog.event_data.Update_Type |  | keyword |
| winlog.event_data.Update_Type_Index |  | keyword |
| winlog.event_data.User |  | keyword |
| winlog.event_data.UserSid |  | keyword |
| winlog.event_data.Version |  | keyword |
| winlog.event_data.Workstation |  | keyword |
| winlog.event_data.param1 |  | keyword |
| winlog.event_data.param2 |  | keyword |
| winlog.event_data.param3 |  | keyword |
| winlog.event_data.param4 |  | keyword |
| winlog.event_data.param5 |  | keyword |
| winlog.event_data.param6 |  | keyword |
| winlog.event_data.param7 |  | keyword |
| winlog.event_data.param8 |  | keyword |
| winlog.event_id | The event identifier. The value is specific to the source of the event.  | keyword |
| winlog.keywords | The keywords are used to classify an event.  | keyword |
| winlog.level | The level assigned to the event such as Information, Warning, or Critical.  | keyword |
| winlog.opcode | The opcode defined in the event. Task and opcode are typically used to identify the location in the application from where the event was logged.  | keyword |
| winlog.process.pid | The process ID (PID) of the process that generated/logged the event. This is often the event collector process and not necessarily the process that the event is about.  | long |
| winlog.process.thread.id |  | long |
| winlog.provider_guid | A globally unique identifier that identifies the provider that logged the event.  | keyword |
| winlog.provider_name | The source of the event log record (the application or service that logged the record).  | keyword |
| winlog.record_id | The record ID of the event log record. The first record written to an event log is record number 1, and other records are numbered sequentially. If the record number reaches the maximum value (2^32^ for the Event Logging API and 2^64^ for the Windows Event Log API), the next record number will be 0.  | keyword |
| winlog.related_activity_id | A globally unique identifier that identifies the activity to which control was transferred to. The related events would then have this identifier as their `activity_id` identifier.  | keyword |
| winlog.task | The task defined in the event. Task and opcode are typically used to identify the location in the application from where the event was logged. The category used by the Event Logging API (on pre Windows Vista operating systems) is written to this field.  | keyword |
| winlog.time_created | The time the event was created. | date |
| winlog.user.domain | The domain that the account associated with this event is a member of.  | keyword |
| winlog.user.identifier | The Windows security identifier (SID) of the account associated with this event. If Winlogbeat cannot resolve the SID to a name, then the `user.name`, `user.domain`, and `user.type` fields will be omitted from the event. If you discover Winlogbeat not resolving SIDs, review the log for clues as to what the problem may be.  | keyword |
| winlog.user.name | Name of the user associated with this event.  | keyword |
| winlog.user.type | The type of account associated with this event.  | keyword |
| winlog.user_data | The event specific data. This field is mutually exclusive with `event_data`.  | object |
| winlog.user_data.FileHash |  | keyword |
| winlog.user_data.FileHashLength |  | long |
| winlog.user_data.FilePath |  | keyword |
| winlog.user_data.FilePathLength |  | long |
| winlog.user_data.Fqbn |  | keyword |
| winlog.user_data.FqbnLength |  | long |
| winlog.user_data.FullFilePath |  | keyword |
| winlog.user_data.FullFilePathLength |  | long |
| winlog.user_data.PolicyName |  | keyword |
| winlog.user_data.PolicyNameLength |  | long |
| winlog.user_data.RuleId |  | keyword |
| winlog.user_data.RuleName |  | keyword |
| winlog.user_data.RuleNameLength |  | long |
| winlog.user_data.RuleSddl |  | keyword |
| winlog.user_data.RuleSddlLength |  | long |
| winlog.user_data.TargetLogonId |  | keyword |
| winlog.user_data.TargetProcessId |  | long |
| winlog.user_data.TargetUser |  | keyword |
| winlog.user_data.xml_name |  | keyword |
| winlog.version | The version number of the event's definition. | long |

