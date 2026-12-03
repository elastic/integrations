# ESET PROTECT

ESET PROTECT enables you to manage ESET products on workstations and servers in a networked environment with up to 50,000 devices from one central location. Using the ESET PROTECT Web Console, you can deploy ESET solutions, manage tasks, enforce security policies, monitor system status, and quickly respond to problems or threats on remote computers.

## Data streams

## Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).


The ESET PROTECT integration collects the following types of logs: Detection, Device, Device Task, Device Vulnerability, Event, Incident and Indicator.

**[Detection](https://help.eset.com/protect_cloud/en-US/admin_ct.html?threats.html)** is used to retrieve detections via the [Incident Management - List detections v1](https://help.eset.com/eset_connect/en-US/incident_management_v1_detections_get.html) endpoint.

**[Device](https://help.eset.com/protect_cloud/en-US/computers.html)** is used to retrieve managed devices via the [Device Management - List managed devices](https://help.eset.com/eset_connect/en-US/device_management_v1_devices_get.html) endpoint.

**[Device Task](https://help.eset.com/protect_cloud/en-US/admin_ct.html?admin_ct.html)** is used to retrieve device tasks via the [Automation - List tasks](https://help.eset.com/eset_connect/en-US/automation_v1_device_tasks_get.html) endpoint.

**[Device Vulnerability](https://help.eset.com/protect_cloud/en-US/vulnerabilities.html)** is used to retrieve device vulnerabilities via the [Vulnerability Management - List device vulnerabilities](https://help.eset.com/eset_connect/en-US/vulnerability_management_v1_device-vulnerabilities_get.html) endpoint. The device names are looked up via the [Device Management - List managed devices](https://help.eset.com/eset_connect/en-US/device_management_v1_devices_get.html) endpoint. The `latest_cdr_vuln` transform keeps only the latest finding of each vulnerability on each device in the `security_solution-eset_protect.vulnerability_latest` index alias.

**[Incident](https://help.eset.com/protect_cloud/en-US/incidents.html)** is used to retrieve incidents via the [Incident Management - List incidents v3](https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_get.html) endpoint. The details of each listed incident, including its affected devices, indicators and MITRE ATT&CK techniques, are retrieved via the [Incident Management - Get incident v3](https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_incidentUuid_get.html) endpoint. Each collected version of an incident is stored as a separate document. Several updates between two polls are stored as one document with the latest values. The `latest_incident` transform keeps only the latest version of each incident in the `logs-eset_protect_latest.incident` index alias.

**[Indicator](https://help.eset.com/protect_cloud/en-US/advanced_search.html)** is used to retrieve indicators via the [Incident Management - List indicators v3](https://help.eset.com/eset_connect/en-US/incident_management_v3_indicators_get.html) endpoint.

**Event** is used to retrieve Detection, Firewall, HIPS, Audit, and ESET Inspect logs using the [Syslog Server](https://help.eset.com/protect_cloud/en-US/admin_server_settings_export_to_syslog.html). ESET notifications are also retrieved but in plain text.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md).

## Setup

### Collect data from ESET Connect

1. [Create API User Account](https://help.eset.com/eset_connect/en-US/create_api_user_account.html)
2. Retrieve the username and password generated during the creation of an API user account.
3. Retrieve the region from the ESET Web Console URL.
4. To collect the Incident and Indicator data streams, give the API user's permission set **Read** access to **Incident Management** in ESET PROTECT, for each tenant to collect. For more details, check the [list of permissions](https://help.eset.com/protect_cloud/en-US/admin_ar_permissions_list.html). Both data streams are disabled by default.

### Collect data from ESET PROTECT via Syslog

Follow these steps to [configure syslog server](https://help.eset.com/protect_cloud/en-US/admin_server_settings_syslog.html):

1. Set the format of the payload to **JSON** (Hint: ESET Notifications are sent as plain text, regardless of the selection made https://help.eset.com/protect_admin/12.0/en-US/events-exported-to-json-format.html).
2. Set the format of the envelope to **Syslog**.
3. Set the minimal log level to **Information** to collect all data.
4. Select all checkboxes to collect logs for all event types.
5. Enter the **IP Address** or **FQDN** of the Elastic Agent that is running the integration in the Destination IP field.

### Enable the integration in Elastic

1. In Kibana navigate to **Management** > **Integrations**.
2. In the search bar, type **ESET PROTECT**.
3. Select the **ESET PROTECT** integration and add it.
4. Configure all required integration parameters, including username, password, and region, to enable data collection from the ESET Connect REST API. For syslog data collection, provide parameters such as listen address, listen port, and SSL settings.
5. Save the integration.

## Logs Reference

### Detection

This is the `Detection` dataset.

#### Example

An example event for `detection` looks as following:

```json
{
    "@timestamp": "2023-10-26T13:36:53.000Z",
    "agent": {
        "ephemeral_id": "3dcfd5ad-093f-4aa4-8467-e173f0576ac2",
        "id": "71d2bd93-9cbb-4439-80c6-0618a92fbc0d",
        "name": "elastic-agent-60664",
        "type": "filebeat",
        "version": "8.19.2"
    },
    "data_stream": {
        "dataset": "eset_protect.detection",
        "namespace": "34625",
        "type": "logs"
    },
    "destination": {
        "as": {
            "number": 29518,
            "organization": {
                "name": "Bredband2 AB"
            }
        },
        "geo": {
            "city_name": "Linköping",
            "continent_name": "Europe",
            "country_iso_code": "SE",
            "country_name": "Sweden",
            "location": {
                "lat": 58.4167,
                "lon": 15.6167
            },
            "region_iso_code": "SE-E",
            "region_name": "Östergötland County"
        },
        "ip": "89.160.20.112",
        "port": 443
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "71d2bd93-9cbb-4439-80c6-0618a92fbc0d",
        "snapshot": false,
        "version": "8.19.2"
    },
    "eset_protect": {
        "detection": {
            "category": "DETECTION_CATEGORY_NETWORK_INTRUSION",
            "context": {
                "circumstances": "Eicar",
                "device_uuid": "xxx-xxxx-1234-5678-xxxxxxxxxxxx",
                "process": {
                    "path": "C:\\Windows\\chrome.exe"
                },
                "user_name": "testingpc\\example"
            },
            "network_communication": {
                "protocol_name": "0",
                "remote": {
                    "ip_address": "89.160.20.112",
                    "port": 443
                }
            },
            "object_hash_sha1": "AAF4C61DDCC5E8A2DABEDE0F3B4820123456789D",
            "object_type_name": "File",
            "object_url": "C:\\Temp\\06516f11-xxxx-xxxx-xxxx-37da66b5de99_ccf7464ba6e2e12e984514f694bfb10d03de77358d8a3afd7a2ffed150ec1df8.zip.e99\\ccf7464ba6e2e12e984514f694bfb10d03de77358d8a3afd7a2ffed150ec1df8",
            "occur_time": "2023-10-26T13:36:53.000Z",
            "severity_level": "SEVERITY_LEVEL_MEDIUM",
            "type_name": "TCP Port scanning attack",
            "uuid": "xxx-xxxx-xxxx-1234-xxxxxxxxxxxx"
        }
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "intrusion_detection"
        ],
        "dataset": "eset_protect.detection",
        "id": "xxx-xxxx-xxxx-1234-xxxxxxxxxxxx",
        "ingested": "2026-12-01T18:53:04Z",
        "kind": "alert",
        "original": "{\"category\":\"DETECTION_CATEGORY_NETWORK_INTRUSION\",\"context\":{\"circumstances\":\"Eicar\",\"deviceUuid\":\"xxx-xxxx-1234-5678-xxxxxxxxxxxx\",\"process\":{\"path\":\"C:\\\\Windows\\\\chrome.exe\"},\"userName\":\"testingpc\\\\example\"},\"deviceDisplayName\":\"\",\"deviceInfo\":{},\"networkCommunication\":{\"protocolName\":\"0\",\"remoteIpAddress\":\"89.160.20.112\",\"remotePort\":443},\"objectHashSha1\":\"AAF4C61DDCC5E8A2DABEDE0F3B4820123456789D\",\"objectTypeName\":\"File\",\"objectUrl\":\"C:\\\\Temp\\\\06516f11-xxxx-xxxx-xxxx-37da66b5de99_ccf7464ba6e2e12e984514f694bfb10d03de77358d8a3afd7a2ffed150ec1df8.zip.e99\\\\ccf7464ba6e2e12e984514f694bfb10d03de77358d8a3afd7a2ffed150ec1df8\",\"occurTime\":\"2023-10-26T13:36:53Z\",\"responses\":[{}],\"severityLevel\":\"SEVERITY_LEVEL_MEDIUM\",\"typeName\":\"TCP Port scanning attack\",\"uuid\":\"xxx-xxxx-xxxx-1234-xxxxxxxxxxxx\"}",
        "reason": "Eicar",
        "type": [
            "info"
        ]
    },
    "file": {
        "hash": {
            "sha1": "aaf4c61ddcc5e8a2dabede0f3b4820123456789d"
        }
    },
    "host": {
        "id": "xxx-xxxx-1234-5678-xxxxxxxxxxxx"
    },
    "input": {
        "type": "cel"
    },
    "message": "Eicar",
    "observer": {
        "product": "ESET PROTECT",
        "type": "ids",
        "vendor": "ESET"
    },
    "process": {
        "executable": "C:\\Windows\\chrome.exe",
        "name": "chrome.exe"
    },
    "related": {
        "hash": [
            "aaf4c61ddcc5e8a2dabede0f3b4820123456789d"
        ],
        "hosts": [
            "xxx-xxxx-1234-5678-xxxxxxxxxxxx"
        ],
        "ip": [
            "89.160.20.112"
        ],
        "user": [
            "example"
        ]
    },
    "rule": {
        "category": "DETECTION_CATEGORY_NETWORK_INTRUSION"
    },
    "tags": [
        "preserve_original_event",
        "preserve_duplicate_custom_fields",
        "forwarded",
        "eset_protect-detection"
    ],
    "threat": {
        "technique": {
            "name": [
                "TCP Port scanning attack"
            ]
        }
    },
    "user": {
        "domain": "testingpc",
        "name": "example"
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
| eset_protect.detection.category | Category of detection. | keyword |
| eset_protect.detection.context.circumstances | Human-friendly description of [detection]'s circumstances. | keyword |
| eset_protect.detection.context.device_uuid | Reference to [device]. | keyword |
| eset_protect.detection.context.process.path | Disk path to the executable. | keyword |
| eset_protect.detection.context.user_name | User name in whose context detection occurred. | keyword |
| eset_protect.detection.display_name | Human-friendly name of the detection. This value can be used to look up details at http://www.virusradar.com/en/threat_encyclopedia. | keyword |
| eset_protect.detection.network_communication.direction | Direction of network communication. | keyword |
| eset_protect.detection.network_communication.local.ip_address | IPv4 or IPv6 address of the device (i.e. the device where detection occurred). | ip |
| eset_protect.detection.network_communication.local.port | TCP or UDP port on the device (i.e. the device where detection occurred). | long |
| eset_protect.detection.network_communication.protocol_name | Human readable name of the protocol used to communicate between local and remote hosts. | keyword |
| eset_protect.detection.network_communication.remote.ip_address | IPv4 or IPv6 address of the remote host (i.e. not the device where detection occurred). | ip |
| eset_protect.detection.network_communication.remote.port | TCP or UDP port on the remote host (i.e. not the device where detection occurred). | long |
| eset_protect.detection.object_hash_sha1 | SHA1 hash of content of scanned object. | keyword |
| eset_protect.detection.object_name | Name/path of scanned object. | keyword |
| eset_protect.detection.object_type_name | Human-friendly type name of scanned object. | keyword |
| eset_protect.detection.object_url | URL (uniform resource locator) of scanned object. | keyword |
| eset_protect.detection.occur_time | Timestamp of detection occurrence. | date |
| eset_protect.detection.responses.description | Human-readable description of the response. | keyword |
| eset_protect.detection.responses.device_restart_required | Response needs restart of the device to be completed. | boolean |
| eset_protect.detection.responses.display_name | Human-friendly name of the response. | keyword |
| eset_protect.detection.responses.protection_name | Human-readable name of the protection that performed the response. | keyword |
| eset_protect.detection.severity_level | Severity levels abstracted to cover all the possible GUIs. Vocabulary is leaving interpretation of severity level completely to API client. | keyword |
| eset_protect.detection.type_name | Human-friendly type of detection. | keyword |
| eset_protect.detection.uuid | Universally Unique Identifier of detection. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| host.ip | Host ip addresses. | ip |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| host.os.family | OS family (such as redhat, debian, freebsd, windows). | keyword |
| host.os.full | Operating system name, including the version or code name. | keyword |
| host.os.full.text | Multi-field of `host.os.full`. | match_only_text |
| host.os.name | Operating system name, without the version. | keyword |
| host.os.name.text | Multi-field of `host.os.name`. | match_only_text |
| host.os.platform | Operating system platform (such centos, ubuntu, windows). | keyword |
| host.os.type | Use the `os.type` field to categorize the operating system into one of the broad commercial families. If the OS you're dealing with is not listed as an expected value, the field should not be populated. Please let us know by opening an issue with ECS, to propose its addition. | keyword |
| host.os.version | Operating system version as a raw string. | keyword |
| input.type | Type of Filebeat input. | keyword |
| log.offset | Log offset. | long |
| observer.product | The product name of the observer. | keyword |
| observer.type | The type of the observer the data is coming from. There is no predefined list of observer types. Some examples are `forwarder`, `firewall`, `ids`, `ips`, `proxy`, `poller`, `sensor`, `APM server`. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| related.ip | All of the IPs seen on your event. | ip |


### Device

This is the `Device` dataset.

#### Example

An example event for `device` looks as following:

```json
{
    "@timestamp": "2024-01-22T09:15:00.000Z",
    "agent": {
        "ephemeral_id": "0e35dbd2-3747-4954-843c-fad624eadeac",
        "id": "feb6bfc0-29f5-4dcd-a009-d934fd9cc894",
        "name": "elastic-agent-43556",
        "type": "filebeat",
        "version": "8.19.2"
    },
    "data_stream": {
        "dataset": "eset_protect.device",
        "namespace": "21491",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "feb6bfc0-29f5-4dcd-a009-d934fd9cc894",
        "snapshot": false,
        "version": "8.19.2"
    },
    "eset_protect": {
        "device": {
            "active_products": [
                "SERVER_SECURITY"
            ],
            "deployed_components": [
                {
                    "display_name": "ESET Server Security",
                    "version": {
                        "name": "11.0.5.0"
                    }
                }
            ],
            "enrollment_status": "DEVICE_ENROLLMENT_STATUS_ENROLLED",
            "etag": "etag-value-5678",
            "functionality_problem_count": 2,
            "functionality_status": "DEVICE_FUNCTIONALITY_STATUS_ATTENTION_REQUIRED",
            "hardware_profiles": [
                {
                    "bios": {
                        "serial_number": "BIOS-SN-5678"
                    },
                    "hard_drives": [
                        {
                            "capacity_bytes": 1000000000000,
                            "display_name": "HDD",
                            "drive_type": "DRIVE_TYPE_HDD",
                            "hardware_encryption_supported": false,
                            "manufacturer_name": "Western Digital",
                            "serial_number": "HD-SN-5678"
                        }
                    ],
                    "network_adapters": [
                        {
                            "mac_address": "11-22-33-44-55-66"
                        },
                        {
                            "mac_address": "AA-BB-CC-DD-EE-01"
                        }
                    ],
                    "processors": [
                        {
                            "architecture": "x86_64",
                            "caption": "Intel Xeon E5-2680",
                            "id": "CPU0",
                            "manufacturer": "Intel"
                        }
                    ]
                }
            ],
            "is_master": true,
            "is_mobile": false,
            "is_muted": true,
            "last_sync_time": "2024-01-22T09:15:00.000Z",
            "management_domain": "example.com",
            "original_display_name": "SERVER01",
            "parent_group_uuid": "group-uuid-XXXX-5678",
            "primary_local_ip_address": "10.0.0.50",
            "type": "DEVICE_TYPE_SERVER"
        }
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "host"
        ],
        "dataset": "eset_protect.device",
        "ingested": "2026-12-01T18:53:53Z",
        "kind": "event",
        "original": "{\"activeProducts\":[\"SERVER_SECURITY\"],\"deployedComponents\":[{\"displayName\":\"ESET Server Security\",\"version\":{\"name\":\"11.0.5.0\"}}],\"deviceType\":\"DEVICE_TYPE_SERVER\",\"displayName\":\"SERVER01\",\"enrollmentStatus\":\"DEVICE_ENROLLMENT_STATUS_ENROLLED\",\"etag\":\"etag-value-5678\",\"functionalityProblemCount\":2,\"functionalityStatus\":\"DEVICE_FUNCTIONALITY_STATUS_ATTENTION_REQUIRED\",\"hardwareProfiles\":[{\"bios\":{\"serialNumber\":\"BIOS-SN-5678\"},\"hardDrives\":[{\"capacityBytes\":1000000000000,\"displayName\":\"HDD\",\"driveType\":\"DRIVE_TYPE_HDD\",\"hardwareEncryptionSupported\":false,\"manufacturerName\":\"Western Digital\",\"serialNumber\":\"HD-SN-5678\"}],\"networkAdapters\":[{\"macAddress\":\"11-22-33-44-55-66\"},{\"macAddress\":\"AA-BB-CC-DD-EE-01\"}],\"processors\":[{\"architecture\":\"x86_64\",\"caption\":\"Intel Xeon E5-2680\",\"id\":\"CPU0\",\"manufacturer\":\"Intel\"}]}],\"isMaster\":true,\"isMobile\":false,\"isMuted\":true,\"lastSyncTime\":\"2024-01-22T09:15:00Z\",\"managementDomain\":\"example.com\",\"operatingSystem\":{\"displayName\":\"Ubuntu Linux 22.04 LTS\",\"version\":{\"name\":\"22.04\"}},\"originalDisplayName\":\"SERVER01\",\"parentGroupUuid\":\"group-uuid-XXXX-5678\",\"primaryLocalIpAddress\":\"10.0.0.50\",\"uuid\":\"device-uuid-XXXX-5678\"}",
        "type": [
            "info"
        ]
    },
    "host": {
        "id": "device-uuid-XXXX-5678",
        "ip": [
            "10.0.0.50"
        ],
        "mac": [
            "11-22-33-44-55-66",
            "AA-BB-CC-DD-EE-01"
        ],
        "name": "SERVER01",
        "os": {
            "family": "linux",
            "full": "Ubuntu Linux 22.04 LTS",
            "name": "Ubuntu Linux 22.04 LTS",
            "platform": "linux",
            "type": "linux",
            "version": "22.04"
        }
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "hosts": [
            "device-uuid-XXXX-5678",
            "SERVER01"
        ],
        "ip": [
            "10.0.0.50"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "eset_protect-device"
    ]
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| eset_protect.device.active_products | List of active ESET product identifiers installed on the device. | keyword |
| eset_protect.device.deployed_components.display_name | Human-friendly name of the deployed ESET component. | keyword |
| eset_protect.device.deployed_components.version.name | Human-readable version string of the deployed component. | keyword |
| eset_protect.device.description | Optional description of the device. | keyword |
| eset_protect.device.display_name | Human-friendly name of the device. | keyword |
| eset_protect.device.enrollment_status | Enrollment status of the device. Possible values: DEVICE_ENROLLMENT_STATUS_ENROLLED, DEVICE_ENROLLMENT_STATUS_UNENROLLED. | keyword |
| eset_protect.device.etag | Opaque entity tag used for cache validation and change detection. | keyword |
| eset_protect.device.functionality_problem_count | Number of active functionality problems on the device. | long |
| eset_protect.device.functionality_status | Functionality status of the device. Possible values: DEVICE_FUNCTIONALITY_STATUS_OK, DEVICE_FUNCTIONALITY_STATUS_ATTENTION_RECOMMENDED, DEVICE_FUNCTIONALITY_STATUS_ATTENTION_REQUIRED. | keyword |
| eset_protect.device.hardware_profiles.bios.serial_number | BIOS serial number. | keyword |
| eset_protect.device.hardware_profiles.hard_drives.capacity_bytes | Total capacity of the drive in bytes. | long |
| eset_protect.device.hardware_profiles.hard_drives.display_name | Human-friendly name of the hard drive. | keyword |
| eset_protect.device.hardware_profiles.hard_drives.drive_type | Type of the drive (e.g. DRIVE_TYPE_SSD, DRIVE_TYPE_HDD). | keyword |
| eset_protect.device.hardware_profiles.hard_drives.hardware_encryption_supported | Whether the drive supports hardware-level encryption. | boolean |
| eset_protect.device.hardware_profiles.hard_drives.manufacturer_name | Name of the drive manufacturer. | keyword |
| eset_protect.device.hardware_profiles.hard_drives.serial_number | Serial number of the hard drive. | keyword |
| eset_protect.device.hardware_profiles.network_adapters.mac_address | MAC address of the network adapter. | keyword |
| eset_protect.device.hardware_profiles.processors.architecture | Processor architecture (e.g. x86_64, ARM). | keyword |
| eset_protect.device.hardware_profiles.processors.caption | Human-readable description of the processor. | keyword |
| eset_protect.device.hardware_profiles.processors.id | Processor identifier as reported by the OS. | keyword |
| eset_protect.device.hardware_profiles.processors.manufacturer | Name of the processor manufacturer. | keyword |
| eset_protect.device.is_master | If true, this device acts as an ESET management master agent. | boolean |
| eset_protect.device.is_mobile | If true, the device is a mobile device. | boolean |
| eset_protect.device.is_muted | If true, the device is muted and alerts are suppressed. | boolean |
| eset_protect.device.labels.name | Label tag applied to the device. | keyword |
| eset_protect.device.last_sync_time | Timestamp of the last successful synchronisation with the ESET PROTECT server. | date |
| eset_protect.device.management_domain | Management domain the device belongs to. | keyword |
| eset_protect.device.original_display_name | Original display name of the device before any rename. | keyword |
| eset_protect.device.owner_uuid | UUID of the user who owns the device. | keyword |
| eset_protect.device.parent_group_uuid | UUID of the parent device group. | keyword |
| eset_protect.device.primary_local_ip_address | Primary local (LAN) IP address of the device. | ip |
| eset_protect.device.public_ip_address | Public (WAN) IP address of the device. | ip |
| eset_protect.device.type | Device type identifier. Possible values: DEVICE_TYPE_DESKTOP, DEVICE_TYPE_SERVER, DEVICE_TYPE_LAPTOP, DEVICE_TYPE_MOBILE, DEVICE_TYPE_VIRTUAL. | keyword |
| eset_protect.device.uuid | Unique identifier of the device. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| host.id | Unique host id. As hostname is not always unique, use values that are meaningful in your environment. Example: The current usage of `beat.name`. | keyword |
| host.ip | Host ip addresses. | ip |
| host.mac | Host MAC addresses. The notation format from RFC 7042 is suggested: Each octet (that is, 8-bit byte) is represented by two [uppercase] hexadecimal digits giving the value of the octet as an unsigned integer. Successive octets are separated by a hyphen. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| host.os.family | OS family (such as redhat, debian, freebsd, windows). | keyword |
| host.os.full | Operating system name, including the version or code name. | keyword |
| host.os.full.text | Multi-field of `host.os.full`. | match_only_text |
| host.os.name | Operating system name, without the version. | keyword |
| host.os.name.text | Multi-field of `host.os.name`. | match_only_text |
| host.os.platform | Operating system platform (such centos, ubuntu, windows). | keyword |
| host.os.type | Use the `os.type` field to categorize the operating system into one of the broad commercial families. If the OS you're dealing with is not listed as an expected value, the field should not be populated. Please let us know by opening an issue with ECS, to propose its addition. | keyword |
| host.os.version | Operating system version as a raw string. | keyword |
| input.type | Type of Filebeat input. | keyword |
| log.offset | Log offset. | long |


### Device Task

This is the `Device Task` dataset.

#### Example

An example event for `device_task` looks as following:

```json
{
    "@timestamp": "2026-12-01T18:54:40.212Z",
    "agent": {
        "ephemeral_id": "3cfe32f3-f7d9-41ae-87b0-fba1a9e1c6fd",
        "id": "5e74d8f1-de6e-4e12-b8f4-2e34f809a9ad",
        "name": "elastic-agent-51914",
        "type": "filebeat",
        "version": "8.19.2"
    },
    "data_stream": {
        "dataset": "eset_protect.device_task",
        "namespace": "74778",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "5e74d8f1-de6e-4e12-b8f4-2e34f809a9ad",
        "snapshot": false,
        "version": "8.19.2"
    },
    "eset_protect": {
        "device_task": {
            "action": {
                "name": "Shutdown computer",
                "params": {
                    "@type": "type.googleapis.com/Era.Common.DataDefinition.Task.ESS.OnDemandScan",
                    "cleaning_enabled": true,
                    "custom_profile_name": "DefaultProfile",
                    "scan_profile": "InDepth",
                    "scan_targets": [
                        "eset://AllTargets"
                    ]
                }
            },
            "description": "Automatically created via context menu",
            "display_name": "Reboot Computer - via context menu",
            "targets": {
                "devices_uuids": [
                    "0205321e-XXXX-XXXX-1234-feeb35010ea7",
                    "0205321e-XXXX-XXXX-5678-feeb35010ea7",
                    "0205321e-XXXX-1234-5678-feeb35010ea7"
                ]
            },
            "triggers": [
                {
                    "manual": {
                        "expire_time": "2023-12-01T01:30:00.000Z"
                    }
                }
            ],
            "uuid": "c93070e0-XXXX-1234-5678-c48f0e5e0b7e",
            "version_id": "1511"
        }
    },
    "event": {
        "action": "Shutdown computer",
        "agent_id_status": "verified",
        "dataset": "eset_protect.device_task",
        "ingested": "2026-12-01T18:54:43Z",
        "kind": "event",
        "original": "{\"action\":{\"name\":\"Shutdown computer\",\"params\":{\"@type\":\"type.googleapis.com/Era.Common.DataDefinition.Task.ESS.OnDemandScan\",\"cleaningEnabled\":true,\"customProfileName\":\"DefaultProfile\",\"scanProfile\":\"InDepth\",\"scanTargets\":[\"eset://AllTargets\"]}},\"description\":\"Automatically created via context menu\",\"displayName\":\"Reboot Computer - via context menu\",\"targets\":{\"devicesUuids\":[\"0205321e-XXXX-XXXX-1234-feeb35010ea7\",\"0205321e-XXXX-XXXX-5678-feeb35010ea7\",\"0205321e-XXXX-1234-5678-feeb35010ea7\"]},\"triggers\":[{\"manual\":{\"expireTime\":\"2023-12-01T01:30:00Z\"}}],\"uuid\":\"c93070e0-XXXX-1234-5678-c48f0e5e0b7e\",\"versionId\":\"1511\"}",
        "type": [
            "info"
        ]
    },
    "host": {
        "id": [
            "0205321e-XXXX-XXXX-1234-feeb35010ea7",
            "0205321e-XXXX-XXXX-5678-feeb35010ea7",
            "0205321e-XXXX-1234-5678-feeb35010ea7"
        ]
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "hosts": [
            "0205321e-XXXX-XXXX-1234-feeb35010ea7",
            "0205321e-XXXX-XXXX-5678-feeb35010ea7",
            "0205321e-XXXX-1234-5678-feeb35010ea7"
        ]
    },
    "tags": [
        "preserve_original_event",
        "preserve_duplicate_custom_fields",
        "forwarded",
        "eset_protect-device_task"
    ]
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| eset_protect.device_task.action.name | Name of the function to execute. | keyword |
| eset_protect.device_task.action.params.@type | A URL/resource name that uniquely identifies the type of the serialized protocol buffer message. | keyword |
| eset_protect.device_task.action.params.actions.cancel_action |  | boolean |
| eset_protect.device_task.action.params.actions.postpone |  | keyword |
| eset_protect.device_task.action.params.cleaning_enabled |  | boolean |
| eset_protect.device_task.action.params.custom_profile_name |  | keyword |
| eset_protect.device_task.action.params.restart |  | boolean |
| eset_protect.device_task.action.params.scan_profile |  | keyword |
| eset_protect.device_task.action.params.scan_targets |  | keyword |
| eset_protect.device_task.description | User's description. | keyword |
| eset_protect.device_task.display_name | User friendly name of the task. | keyword |
| eset_protect.device_task.targets.device_groups_uuids | Task can be assigned to groups of devices. | keyword |
| eset_protect.device_task.targets.devices_uuids | Task can be assigned to individual devices, for example if task run failed on these devices. | keyword |
| eset_protect.device_task.triggers.manual.create_time | When the manual trigger has been created. Task can only be triggered after this time. | date |
| eset_protect.device_task.triggers.manual.expire_time | Task is not triggered after this time. | date |
| eset_protect.device_task.uuid | Universally Unique Identifier for device task. | keyword |
| eset_protect.device_task.version_id | Identifier of entity version. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of Filebeat input. | keyword |
| log.offset | Log offset. | long |


### Device Vulnerability

This is the `Device Vulnerability` dataset.

#### Example

An example event for `device_vulnerability` looks as following:

```json
{
    "@timestamp": "2026-12-01T18:55:30.295Z",
    "agent": {
        "ephemeral_id": "c94579c1-f85b-4aeb-ae25-0c42dc55cf34",
        "id": "fb13a7a4-67c1-4c15-87b9-88142a5ad24a",
        "name": "elastic-agent-86006",
        "type": "filebeat",
        "version": "8.19.2"
    },
    "data_stream": {
        "dataset": "eset_protect.device_vulnerability",
        "namespace": "29614",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "fb13a7a4-67c1-4c15-87b9-88142a5ad24a",
        "snapshot": false,
        "version": "8.19.2"
    },
    "eset_protect": {
        "device_vulnerability": {
            "application": {
                "developer_display_name": "Google LLC",
                "display_name": "Google Chrome",
                "uuid": "app-uuid-XXXX-1234",
                "version": {
                    "id": "0",
                    "major": 120,
                    "minor": 0,
                    "name": "120.0.6099.109",
                    "patch": 6099
                }
            },
            "cve_number": "CVE-2024-0519",
            "device_group_uuid": "group-uuid-XXXX-0001",
            "first_detect_time": "2024-01-15T08:30:00Z",
            "last_detect_time": "2024-01-20T10:15:00Z",
            "patch_available": true,
            "risk_score": 72,
            "severity": "SEVERITY_LEVEL_HIGH",
            "type": "application",
            "vulnerability_id": 98765
        }
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "vulnerability"
        ],
        "dataset": "eset_protect.device_vulnerability",
        "ingested": "2026-12-01T18:55:33Z",
        "kind": "event",
        "original": "{\"applicationVulnerability\":{\"application\":{\"developerDisplayName\":\"Google LLC\",\"displayName\":\"Google Chrome\",\"uuid\":\"app-uuid-XXXX-1234\",\"version\":{\"id\":\"0\",\"major\":120,\"minor\":0,\"name\":\"120.0.6099.109\",\"patch\":6099}},\"cveNumber\":\"CVE-2024-0519\",\"firstDetectTime\":\"2024-01-15T08:30:00Z\",\"lastDetectTime\":\"2024-01-20T10:15:00Z\",\"patchAvailable\":true,\"riskScore\":72,\"severity\":\"SEVERITY_LEVEL_HIGH\",\"vulnerabilityId\":98765},\"availablePatchUuids\":[],\"deviceDisplayName\":\"WORKSTATION01\",\"deviceGroupUuid\":\"group-uuid-XXXX-0001\",\"deviceUuid\":\"device-uuid-XXXX-1234\"}",
        "type": [
            "info"
        ]
    },
    "host": {
        "id": "device-uuid-XXXX-1234",
        "name": "WORKSTATION01"
    },
    "input": {
        "type": "cel"
    },
    "observer": {
        "product": "ESET PROTECT",
        "vendor": "ESET"
    },
    "package": {
        "name": "Google Chrome",
        "vendor": "Google LLC",
        "version": "120.0.6099.109"
    },
    "related": {
        "hosts": [
            "WORKSTATION01",
            "device-uuid-XXXX-1234"
        ]
    },
    "resource": {
        "id": "device-uuid-XXXX-1234",
        "name": "WORKSTATION01"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "eset_protect-device_vulnerability"
    ],
    "vulnerability": {
        "enumeration": "CVE",
        "id": "CVE-2024-0519",
        "scanner": {
            "vendor": "ESET"
        },
        "severity": "high",
        "title": "Vulnerability found in Google Chrome 120.0.6099.109 - CVE-2024-0519"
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
| eset_protect.device_vulnerability.application.developer_display_name | A human-readable name of the application developer. | keyword |
| eset_protect.device_vulnerability.application.display_name | A human-friendly name of the application. | keyword |
| eset_protect.device_vulnerability.application.uuid | Unique identifier of the application. | keyword |
| eset_protect.device_vulnerability.application.version.id | Internal version identifier. | keyword |
| eset_protect.device_vulnerability.application.version.major | Major version number component. | long |
| eset_protect.device_vulnerability.application.version.minor | Minor version number component. | long |
| eset_protect.device_vulnerability.application.version.name | Human-readable version string. | keyword |
| eset_protect.device_vulnerability.application.version.patch | Patch version number component. | long |
| eset_protect.device_vulnerability.available_patch_uuids | UUIDs of patches available to remediate this vulnerability. | keyword |
| eset_protect.device_vulnerability.cve_number | A CVE identifier string. | keyword |
| eset_protect.device_vulnerability.device_group_uuid | UUID of the device group the vulnerable device belongs to. | keyword |
| eset_protect.device_vulnerability.device_uuid | Unique identifier of the vulnerable device. Duplicate of host.id. | keyword |
| eset_protect.device_vulnerability.first_detect_time | When the vulnerability was detected for the first time. | date |
| eset_protect.device_vulnerability.last_detect_time | When the vulnerability was last observed. | date |
| eset_protect.device_vulnerability.os_family_id | Operating system family identifier (OS vulnerability only). Known values: 1 (Windows), 2 (Linux), 3 (Mac OS), 7 (Unix). | long |
| eset_protect.device_vulnerability.package.display_name | A human-friendly name of the package. | keyword |
| eset_protect.device_vulnerability.package.name | Package name as indexed within the package manager. | keyword |
| eset_protect.device_vulnerability.package.package_manager_type | Type of package manager (e.g. PACKAGE_MANAGER_TYPE_APT). | keyword |
| eset_protect.device_vulnerability.package.version_name | Human-readable name of the package version. | keyword |
| eset_protect.device_vulnerability.patch_available | If true, a patch fixing this vulnerability is available. | boolean |
| eset_protect.device_vulnerability.risk_score | How risky the vulnerability is, ranging from 0 (no threat) to 100 (threat). | long |
| eset_protect.device_vulnerability.severity | Severity level of the vulnerability. | keyword |
| eset_protect.device_vulnerability.type | Vulnerability type: application, os, or package. | keyword |
| eset_protect.device_vulnerability.vulnerability_id | Vulnerability catalog ID. | long |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| host.id | Unique host id. As hostname is not always unique, use values that are meaningful in your environment. Example: The current usage of `beat.name`. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| input.type | Type of Filebeat input. | keyword |
| log.offset | Log offset. | long |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| package.name | Name of the affected software package or application. | keyword |
| package.vendor | Developer or vendor of the affected software (from application vulnerabilities). | keyword |
| package.version | Version of the affected software package or application. | keyword |
| resource.id | Unique identifier of the affected device. Equal to host.id. | keyword |
| resource.name | Display name of the affected device. | keyword |
| vulnerability.enumeration | The type of identifier used for this vulnerability. For example (https://cve.mitre.org/about/) | keyword |
| vulnerability.id | The identification (ID) is the number portion of a vulnerability entry. It includes a unique identification number for the vulnerability. For example (https://cve.mitre.org/about/faqs.html#what_is_cve_id) | keyword |
| vulnerability.scanner.vendor | The name of the vulnerability scanner vendor. | keyword |
| vulnerability.severity | The severity of the vulnerability can help with metrics and internal prioritization regarding remediation. For example (https://nvd.nist.gov/vuln-metrics/cvss) | keyword |
| vulnerability.title | Human-readable title for this vulnerability finding. | keyword |


### Event

This is the `Event` dataset.

#### Example

An example event for `event` looks as following:

```json
{
    "@timestamp": "2021-06-21T03:56:20.000Z",
    "agent": {
        "ephemeral_id": "1983e2cb-b1fd-4f3e-8f4d-6fdfe3eff3b7",
        "id": "40bca153-913b-498a-a59c-35cfe4f43077",
        "name": "elastic-agent-99895",
        "type": "filebeat",
        "version": "8.19.2"
    },
    "data_stream": {
        "dataset": "eset_protect.event",
        "namespace": "34020",
        "type": "logs"
    },
    "destination": {
        "as": {
            "number": 29518,
            "organization": {
                "name": "Bredband2 AB"
            }
        },
        "geo": {
            "city_name": "Linköping",
            "continent_name": "Europe",
            "country_iso_code": "SE",
            "country_name": "Sweden",
            "location": {
                "lat": 58.4167,
                "lon": 15.6167
            },
            "region_iso_code": "SE-E",
            "region_name": "Östergötland County"
        },
        "ip": "89.160.20.128"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "40bca153-913b-498a-a59c-35cfe4f43077",
        "snapshot": false,
        "version": "8.19.2"
    },
    "eset_protect": {
        "event": {
            "action_taken": "blocked",
            "group_description": "Lost & found static group",
            "group_name": "All/Lost & found",
            "hash": "ABCDAA625E6961037B8904E113FD0C232A7D0EDC",
            "hostname": "win-test",
            "ipv4": "192.168.30.30",
            "is_handled": false,
            "name": "An attempt to connect to URL",
            "object_uri": "https://test.com",
            "occurred": "2021-06-21T03:56:20.000Z",
            "os_name": "Microsoft Windows 11 Pro",
            "processname": "C:\\Program Files\\Web browser\\brwser.exe",
            "rule_id": "Blocked by PUA blacklist",
            "scanner_id": "HTTP filter",
            "severity": "Warning",
            "source_uuid": "d9477661-8fa4-4144-b8d4-e37b983bcd69",
            "target_address": "89.160.20.128",
            "target_address_type": "IPv4",
            "type": "FilteredWebsites_Event",
            "username": "WIN-TEST\\Administrator"
        }
    },
    "event": {
        "action": "blocked",
        "agent_id_status": "verified",
        "category": [
            "web"
        ],
        "dataset": "eset_protect.event",
        "ingested": "2026-12-01T18:56:26Z",
        "kind": "alert",
        "original": "{\"event_type\":\"FilteredWebsites_Event\",\"ipv4\":\"192.168.30.30\",\"hostname\":\"win-test\",\"group_name\":\"All/Lost & found\",\"os_name\":\"Microsoft Windows 11 Pro\",\"group_description\":\"Lost & found static group\",\"source_uuid\":\"d9477661-8fa4-4144-b8d4-e37b983bcd69\",\"occured\":\"21-Jun-2021 03:56:20\",\"severity\":\"Warning\",\"event\":\"An attempt to connect to URL\",\"target_address\":\"89.160.20.128\",\"target_address_type\":\"IPv4\",\"scanner_id\":\"HTTP filter\",\"action_taken\":\"blocked\",\"object_uri\":\"https://test.com\",\"hash\":\"ABCDAA625E6961037B8904E113FD0C232A7D0EDC\",\"username\":\"WIN-TEST\\\\Administrator\",\"processname\":\"C:\\\\Program Files\\\\Web browser\\\\brwser.exe\",\"rule_id\":\"Blocked by PUA blacklist\"}",
        "type": [
            "info"
        ]
    },
    "group": {
        "name": "All/Lost & found"
    },
    "host": {
        "hostname": "win-test",
        "id": "d9477661-8fa4-4144-b8d4-e37b983bcd69",
        "ip": [
            "192.168.30.30"
        ],
        "name": "win-test",
        "os": {
            "name": "Microsoft Windows 11 Pro"
        }
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.19.0.3:35556"
        },
        "syslog": {
            "appname": "ERAServer",
            "facility": {
                "code": 1,
                "name": "user-level"
            },
            "hostname": "co7",
            "priority": 15,
            "procid": "75",
            "severity": {
                "code": 7,
                "name": "Debug"
            }
        }
    },
    "message": "An attempt to connect to URL",
    "process": {
        "executable": "C:\\Program Files\\Web browser\\brwser.exe",
        "name": "brwser.exe"
    },
    "related": {
        "hash": [
            "abcdaa625e6961037b8904e113fd0c232a7d0edc"
        ],
        "hosts": [
            "win-test",
            "d9477661-8fa4-4144-b8d4-e37b983bcd69"
        ],
        "ip": [
            "192.168.30.30",
            "89.160.20.128"
        ],
        "user": [
            "Administrator"
        ]
    },
    "rule": {
        "name": "Blocked by PUA blacklist"
    },
    "tags": [
        "preserve_original_event",
        "preserve_duplicate_custom_fields",
        "forwarded",
        "eset_protect-event"
    ],
    "threat": {
        "indicator": {
            "provider": "ESET PROTECT"
        }
    },
    "user": {
        "domain": "WIN-TEST",
        "name": "Administrator"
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
| email.attachments | A list of objects describing the attachment files sent along with an email message. | nested |
| email.attachments.file.name | Name of the attachment file including the file extension. | keyword |
| email.from.address | The email address of the sender, typically from the RFC 5322 `From:` header field. | keyword |
| email.subject | A brief summary of the topic of the message. | keyword |
| email.subject.text | Multi-field of `email.subject`. | match_only_text |
| eset_protect.event.account | Name of the user account associated with the event. | keyword |
| eset_protect.event.action | Action taken. | keyword |
| eset_protect.event.action_error | Error message if the "action" was not successful. | keyword |
| eset_protect.event.action_taken | Action taken by the Endpoint. | keyword |
| eset_protect.event.aggregate_count | How many exact same messages were generated by the endpoint between two consecutive replications between ESET PROTECT Server and managing ESET Management Agent. | long |
| eset_protect.event.application | Application name associated with the event. | keyword |
| eset_protect.event.cause |  | keyword |
| eset_protect.event.circumstances | Short description of what caused the event. | keyword |
| eset_protect.event.command_line | Command line of process which triggered detection. | keyword |
| eset_protect.event.computer_severity_score | Computer severity score associated with the event. | long |
| eset_protect.event.count | Number of alerts of this type generated since last alarm. | long |
| eset_protect.event.description | Description of the blocked file. | keyword |
| eset_protect.event.detail | Detailed description of the action. | keyword |
| eset_protect.event.detection_uuid | A detection's unique identifier can be used to query details via ESET CONNECT API. | keyword |
| eset_protect.event.domain | Audit log domain. | keyword |
| eset_protect.event.eialarmid | ID sub-part of the alarm link ($1 in ^http.\*/alarm/([0-9]+)$). | keyword |
| eset_protect.event.eiconsolelink | Link to the alarm in ESET Inspect console. | keyword |
| eset_protect.event.engine_version | Version of the scanning engine. | keyword |
| eset_protect.event.firstseen | Time and date when the detection was found for the first time at that machine. | date |
| eset_protect.event.group_description | Description of the static group. | keyword |
| eset_protect.event.group_name | The full path to the static group of the computer generating the event. If the path is longer than 255 characters, group_name only contains the static group name. | keyword |
| eset_protect.event.handled | Indicates whether or not the detection was handled. | keyword |
| eset_protect.event.hash | SHA1 or SHA256 hash associated with the event. | keyword |
| eset_protect.event.hostname | Hostname of the computer generating the event. | keyword |
| eset_protect.event.inbound | Whether or not the connection was inbound. | boolean |
| eset_protect.event.ipv4 | IPv4 address of the computer generating the event. | ip |
| eset_protect.event.ipv6 | IPv6 address of the computer generating the event. | ip |
| eset_protect.event.is_handled | Indicates whether or not the detection was handled. | boolean |
| eset_protect.event.name | Event name. | keyword |
| eset_protect.event.need_restart | Whether or not the restart is needed. | boolean |
| eset_protect.event.object_type | Type of object related to this event. | keyword |
| eset_protect.event.object_uri | Object URI associated with the event. | keyword |
| eset_protect.event.occurred | UTC time of occurrence of the event. Format is %d-%b-%Y %H:%M:%S. | date |
| eset_protect.event.operation | Operation associated with the event. | keyword |
| eset_protect.event.os_name | Information about the computer´s operating system. | keyword |
| eset_protect.event.processname | Name of the process associated with the event. | keyword |
| eset_protect.event.protocol | Protocol associated with the event. | keyword |
| eset_protect.event.result | Result of the action. | keyword |
| eset_protect.event.rule_id | Rule ID associated with the event. | keyword |
| eset_protect.event.rulename | Rule name associated with the event. | keyword |
| eset_protect.event.scan_id | Scan ID associated with the event. | keyword |
| eset_protect.event.scanner_id | Scanner ID associated with the event. | keyword |
| eset_protect.event.severity | Severity of the event. Possible values (from least severe to most severe) are: Information, Notice, Warning, Error, Critical, Fatal. | keyword |
| eset_protect.event.severity_score | Rule severity score associated with the event. | long |
| eset_protect.event.source_address | Address of the event source. | ip |
| eset_protect.event.source_address_type | Type of address of the event source. | keyword |
| eset_protect.event.source_port | Port of the event source. | long |
| eset_protect.event.source_uuid | UUID of the computer generating the event. | keyword |
| eset_protect.event.target | Target action is operating on. | keyword |
| eset_protect.event.target_address | Address of the event destination. | ip |
| eset_protect.event.target_address_type | Type of address of the event destination. | keyword |
| eset_protect.event.target_port | Port of the event destination. | long |
| eset_protect.event.threat_flags | Detection related flags. | keyword |
| eset_protect.event.threat_handled | Indicates whether or not the detection was handled. | boolean |
| eset_protect.event.threat_name | Name of the detection. | keyword |
| eset_protect.event.threat_type | Type of detection. | keyword |
| eset_protect.event.trigger_event | Description of event which triggered detection. | keyword |
| eset_protect.event.type | Type of exported events. | keyword |
| eset_protect.event.username | Name of the user account associated with the event. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of Filebeat input. | keyword |
| log.offset | Log offset. | long |
| log.source.address | Source address from which the log event was read / sent from. | keyword |


### Incident

This is the `Incident` dataset.

#### Example

An example event for `incident` looks as following:

```json
{
    "@timestamp": "2026-11-17T05:36:41.345Z",
    "agent": {
        "ephemeral_id": "696ed3fe-f008-4219-a412-593bf19c2583",
        "id": "d6ed600f-d579-4893-8270-f5f9a64c11a4",
        "name": "elastic-agent-75041",
        "type": "filebeat",
        "version": "8.19.2"
    },
    "data_stream": {
        "dataset": "eset_protect.incident",
        "namespace": "20170",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "d6ed600f-d579-4893-8270-f5f9a64c11a4",
        "snapshot": false,
        "version": "8.19.2"
    },
    "eset_protect": {
        "incident": {
            "affected_assets": [
                {
                    "device_uuid": "0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b"
                },
                {
                    "identity_uuid": "a3d2c1b0-9e8f-4a7b-8c6d-5e4f3a2b1c0d"
                }
            ],
            "create_time": "2026-11-17T05:36:31.499Z",
            "description": "#### Overview\n**EICAR test artifacts blocked and remediated on example-host-01.** A high-integrity `powershell.exe` and a high-integrity `msedge.exe`, both run by *alice.johnson*, attempted to access EICAR test content; local real-time protection deleted the file and the HTTP filter terminated the remote connection on [example-host-01](https://protect.eset.com?key_type=ENTITIES_V1&open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGimqBiYKJDBiN2UzZjJhLTVjNGQtNGU2Zi05YTFiLTJjM2Q0ZTVmNmE3Yg&stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f).\n\n#### Story\n- A high-integrity [powershell.exe](https://protect.eset.com?key_type=ENTITIES_V1&open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGlHCBk4KTAokZTFhMmIzYzQtZDVlNi04ZjcwLWExODItMDAwMDAwMDAxMjAwEiQwYjdlM2YyYS01YzRkLTRlNmYtOWExYi0yYzNkNGU1ZjZhN2I&stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f) executed as *alice.johnson* on [example-host-01](https://protect.eset.com?key_type=ENTITIES_V1&open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGimqBiYKJDBiN2UzZjJhLTVjNGQtNGU2Zi05YTFiLTJjM2Q0ZTVmNmE3Yg&stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f) accessed the file `%DESKTOP%\\eicar1.txt`; the file was identified as `Eicar` and real-time file system protection performed a file-cleaned deletion successfully.\n- Later, a high-integrity [msedge.exe](https://protect.eset.com?key_type=ENTITIES_V1&open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGlHCBk4KTAokZjJiM2M0ZDUtZTZmNy04MDgxLWIyOTMtMDAwMDAwMDAxMjAwEiQwYjdlM2YyYS01YzRkLTRlNmYtOWExYi0yYzNkNGU1ZjZhN2I&stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f) run by *alice.johnson* on [example-host-01](https://protect.eset.com?key_type=ENTITIES_V1&open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGimqBiYKJDBiN2UzZjJhLTVjNGQtNGU2Zi05YTFiLTJjM2Q0ZTVmNmE3Yg&stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f) attempted to access the URL `hxxps[://]secure[.]eicar[.]org/eicar[.]com[.]txt`; the HTTP filter terminated the connection and the action was successfully remediated.\n\n#### Threat Assessment\n- Primary concern: test/malicious test artifact access (EICAR) by elevated processes; both instances were detected and remediated.\n",
            "display_name": "EICAR content blocked and remediated on example-host-01 (powershell and msedge)",
            "indicator_uuids": [
                "623f7b0d-f9c1-5415-b35c-c8e6f26c6cb3",
                "34ad2631-5d06-50f0-9457-cae8665cbee7"
            ],
            "mitre_technique_ids": [
                "T1059.001",
                "T1105"
            ],
            "owner_uuid": "6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8",
            "resolve_reason": "INCIDENT_RESOLVE_REASON_UNSPECIFIED",
            "severity": "INCIDENT_SEVERITY_LEVEL_MEDIUM",
            "status": "INCIDENT_STATUS_OPEN",
            "update_time": "2026-11-17T05:36:41.345Z",
            "uuid": "1f3e5a7c-9b2d-4e6f-8a1c-3e5f7a9b1c2d"
        }
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "intrusion_detection"
        ],
        "created": "2026-11-17T05:36:31.499Z",
        "dataset": "eset_protect.incident",
        "id": "1f3e5a7c-9b2d-4e6f-8a1c-3e5f7a9b1c2d",
        "ingested": "2026-12-01T18:57:13Z",
        "kind": "alert",
        "original": "{\"affectedAssets\":[{\"deviceUuid\":\"0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b\"},{\"identityUuid\":\"a3d2c1b0-9e8f-4a7b-8c6d-5e4f3a2b1c0d\"}],\"assigneeUuid\":\"\",\"authorUuid\":\"00000000-0000-0000-0000-000000000000\",\"createTime\":\"2026-11-17T05:36:31.499539Z\",\"description\":\"#### Overview\\n**EICAR test artifacts blocked and remediated on example-host-01.** A high-integrity `powershell.exe` and a high-integrity `msedge.exe`, both run by *alice.johnson*, attempted to access EICAR test content; local real-time protection deleted the file and the HTTP filter terminated the remote connection on [example-host-01](https://protect.eset.com?key_type=ENTITIES_V1\\u0026open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGimqBiYKJDBiN2UzZjJhLTVjNGQtNGU2Zi05YTFiLTJjM2Q0ZTVmNmE3Yg\\u0026stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f).\\n\\n#### Story\\n- A high-integrity [powershell.exe](https://protect.eset.com?key_type=ENTITIES_V1\\u0026open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGlHCBk4KTAokZTFhMmIzYzQtZDVlNi04ZjcwLWExODItMDAwMDAwMDAxMjAwEiQwYjdlM2YyYS01YzRkLTRlNmYtOWExYi0yYzNkNGU1ZjZhN2I\\u0026stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f) executed as *alice.johnson* on [example-host-01](https://protect.eset.com?key_type=ENTITIES_V1\\u0026open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGimqBiYKJDBiN2UzZjJhLTVjNGQtNGU2Zi05YTFiLTJjM2Q0ZTVmNmE3Yg\\u0026stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f) accessed the file `%DESKTOP%\\\\eicar1.txt`; the file was identified as `Eicar` and real-time file system protection performed a file-cleaned deletion successfully.\\n- Later, a high-integrity [msedge.exe](https://protect.eset.com?key_type=ENTITIES_V1\\u0026open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGlHCBk4KTAokZjJiM2M0ZDUtZTZmNy04MDgxLWIyOTMtMDAwMDAwMDAxMjAwEiQwYjdlM2YyYS01YzRkLTRlNmYtOWExYi0yYzNkNGU1ZjZhN2I\\u0026stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f) run by *alice.johnson* on [example-host-01](https://protect.eset.com?key_type=ENTITIES_V1\\u0026open_key=CiQ2ZjFkMmMzYi00YTVlLTRmNjAtODE3Mi05M2E0YjVjNmQ3ZTgSJgokMWYzZTVhN2MtOWIyZC00ZTZmLThhMWMtM2U1ZjdhOWIxYzJkGimqBiYKJDBiN2UzZjJhLTVjNGQtNGU2Zi05YTFiLTJjM2Q0ZTVmNmE3Yg\\u0026stack=c4b3a291-8f7e-4d6c-9b5a-4e3d2c1b0a9f) attempted to access the URL `hxxps[://]secure[.]eicar[.]org/eicar[.]com[.]txt`; the HTTP filter terminated the connection and the action was successfully remediated.\\n\\n#### Threat Assessment\\n- Primary concern: test/malicious test artifact access (EICAR) by elevated processes; both instances were detected and remediated.\\n\",\"displayName\":\"EICAR content blocked and remediated on example-host-01 (powershell and msedge)\",\"editorUuid\":\"00000000-0000-0000-0000-000000000000\",\"indicatorUuids\":[\"623f7b0d-f9c1-5415-b35c-c8e6f26c6cb3\",\"34ad2631-5d06-50f0-9457-cae8665cbee7\"],\"mitreTechniqueIds\":[\"T1059.001\",\"T1105\"],\"ownerUuid\":\"6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8\",\"resolveReason\":\"INCIDENT_RESOLVE_REASON_UNSPECIFIED\",\"severity\":\"INCIDENT_SEVERITY_LEVEL_MEDIUM\",\"status\":\"INCIDENT_STATUS_OPEN\",\"tags\":[],\"updateTime\":\"2026-11-17T05:36:41.345673Z\",\"uuid\":\"1f3e5a7c-9b2d-4e6f-8a1c-3e5f7a9b1c2d\"}",
        "severity": 47,
        "type": [
            "info"
        ]
    },
    "host": {
        "id": [
            "0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "EICAR content blocked and remediated on example-host-01 (powershell and msedge)",
    "observer": {
        "product": "ESET PROTECT",
        "vendor": "ESET"
    },
    "organization": {
        "id": "6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8"
    },
    "related": {
        "hosts": [
            "0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b"
        ],
        "user": [
            "a3d2c1b0-9e8f-4a7b-8c6d-5e4f3a2b1c0d"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "eset_protect-incident"
    ],
    "threat": {
        "framework": "MITRE ATT&CK",
        "technique": {
            "id": [
                "T1059",
                "T1105"
            ],
            "subtechnique": {
                "id": [
                    "T1059.001"
                ]
            }
        }
    }
}
```

**Exported fields**

| Field | Description | Type | Unit |
|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |
| eset_protect.incident.affected_assets.device_uuid | Reference to the device. | keyword |  |
| eset_protect.incident.affected_assets.identity_uuid | Reference to the identity. | keyword |  |
| eset_protect.incident.assignee_uuid | User responsible for investigation and remediation. | keyword |  |
| eset_protect.incident.author_uuid | Principal responsible for the first revision of the entity. It might be the identification of the user. | keyword |  |
| eset_protect.incident.create_time | Timestamp for when the incident was created. | date |  |
| eset_protect.incident.description | Arbitrary text describing the incident. | match_only_text |  |
| eset_protect.incident.display_name | Human-readable name of the incident. | keyword |  |
| eset_protect.incident.editor_uuid | Principal responsible for the revision of the entity. It might be the identification of the user. Every revision might have a different editor. For non-revisioned entities, the editor denotes the author of the last revision. For just-created entities, `author` and `editor` are the same. | keyword |  |
| eset_protect.incident.indicator_uuids | List of incident indicators. | keyword |  |
| eset_protect.incident.mitre_technique_ids | List of MITRE ATT&CK® techniques used in this incident. | keyword |  |
| eset_protect.incident.owner_uuid | Identifier of the tenant who owns this object. | keyword |  |
| eset_protect.incident.resolve_reason | Possible reasons for the resolved incident. INCIDENT_RESOLVE_REASON_UNSPECIFIED: fallback. INCIDENT_RESOLVE_REASON_TRUE_POSITIVE: The incident was a true positive, indicating a genuine security threat. INCIDENT_RESOLVE_REASON_FALSE_POSITIVE: The incident was initially thought to be a security threat but later determined to be a false alarm. INCIDENT_RESOLVE_REASON_SUSPICIOUS: The incident is not a confirmed threat (true positive), but investigating it can provide valuable insights into user behavior patterns and help mitigate potential attacks. | keyword |  |
| eset_protect.incident.response_duration | Time taken to respond to the incident. | double | s |
| eset_protect.incident.severity | Severity levels abstracted to cover all the possible GUIs. Vocabulary leaves the interpretation of the severity level entirely to the API client. INCIDENT_SEVERITY_LEVEL_UNSPECIFIED: fallback. INCIDENT_SEVERITY_LEVEL_LOW: In some GUIs known as `Warning`. INCIDENT_SEVERITY_LEVEL_MEDIUM: In some GUIs known as `Error` or `Threat`. INCIDENT_SEVERITY_LEVEL_HIGH: In some GUIs known as `Critical`. | keyword |  |
| eset_protect.incident.status | Defines an enumeration for the incident status. INCIDENT_STATUS_UNSPECIFIED: fallback. INCIDENT_STATUS_OPEN: The incident is OPEN (also known as NEW) and has been reported or detected. INCIDENT_STATUS_IN_PROGRESS: The incident is currently in progress and being actively addressed. INCIDENT_STATUS_CLOSED: The incident has been closed, and the necessary actions have been taken. INCIDENT_STATUS_WAITING_FOR_INPUT: The incident is awaiting input from the customer. | keyword |  |
| eset_protect.incident.tags | List of tags associated with the incident. | keyword |  |
| eset_protect.incident.triage_duration | Duration for which the incident remained in the triage status. | double | s |
| eset_protect.incident.update_time | Represents the timestamp when the resource was most recently updated. Any change to the resource made by users (create/update/delete) must update this value; changes to the resource made internally by the service should refresh this value unless specified otherwise on the entity level. | date |  |
| eset_protect.incident.uuid | Unique identifier of the entity. | keyword |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |
| input.type | Type of filebeat input. | keyword |  |
| labels.is_transform_source | Distinguishes between documents that are a source for a transform and documents that are an output of a transform, to facilitate easier filtering. | constant_keyword |  |
| log.offset | Log offset. | long |  |


### Indicator

This is the `Indicator` dataset.

#### Example

An example event for `indicator` looks as following:

```json
{
    "@timestamp": "2026-11-17T05:28:36.862Z",
    "agent": {
        "ephemeral_id": "1ba3b7eb-d101-448d-86fe-6a3e66f77655",
        "id": "98a928ac-16a9-4161-a797-6d51688e2990",
        "name": "elastic-agent-84361",
        "type": "filebeat",
        "version": "8.19.2"
    },
    "data_stream": {
        "dataset": "eset_protect.indicator",
        "namespace": "33191",
        "type": "logs"
    },
    "device": {
        "manufacturer": "VMware, Inc.",
        "model": {
            "name": "VMware7,1"
        },
        "serial_number": "VMware-42 0a 1b 2c 3d 4e 5f 60-71 82 93 a4 b5 c6 d7 e8"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "98a928ac-16a9-4161-a797-6d51688e2990",
        "snapshot": false,
        "version": "8.19.2"
    },
    "eset_protect": {
        "indicator": {
            "agent": {
                "build": {
                    "original": "13.3.1192.0:13.0.12007.0:[34174 (20261117)]"
                },
                "type": "endpoint-security",
                "version": "13.3.1192.0"
            },
            "ecs": {
                "version": "8.17"
            },
            "eset": {
                "correlation_id": "7e4a0c6b-3f8d-4b2e-1a9c-5d7f3b1e9a2c",
                "epc_instance": {
                    "id": "3e9d1c7a-5b2f-4a8e-9c6d-1f0e2d3c4b5a"
                },
                "file": {
                    "code_signature": {
                        "exists": false,
                        "status": "none",
                        "trusted": false,
                        "valid": false
                    }
                },
                "handling_status": "remediated",
                "host": {
                    "group_path": [
                        "All",
                        "Lost & found"
                    ],
                    "id": "0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b",
                    "network_isolated": false
                },
                "object_uri": "file:///C:/Users/alice.johnson/Desktop/eicar1.txt",
                "process": {
                    "integrity_level": "high",
                    "username": "EXAMPLE-HOST-01\\alice.johnson"
                },
                "scan": {
                    "id": "virlog.dat",
                    "scanner_version": "34174 (20261117)"
                },
                "severity": "Warning",
                "tenant_id": "6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8",
                "threat_category": "unspecified",
                "triggering_event": {
                    "type": "FileCreated"
                }
            },
            "event": {
                "dataset": "eset.antivirus",
                "ingested": "2026-11-17T05:35:11.765223800Z",
                "module": "eset",
                "severity": 2
            },
            "metadata": {
                "correlation_id": "7e4a0c6b-3f8d-4b2e-1a9c-5d7f3b1e9a2c",
                "routing": {
                    "shard_key": "3e9d1c7a-5b2f-4a8e-9c6d-1f0e2d3c4b5a",
                    "tenant_id": "6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8"
                },
                "severity_level": "Warning"
            },
            "process": {
                "user": {
                    "domain": "EXAMPLE-HOST-01"
                }
            },
            "uuid": "623f7b0d-f9c1-5415-b35c-c8e6f26c6cb3"
        }
    },
    "event": {
        "action": "file-cleaned",
        "agent_id_status": "verified",
        "category": [
            "malware",
            "intrusion_detection",
            "file"
        ],
        "created": "2026-11-17T05:28:37.033579Z",
        "dataset": "eset_protect.indicator",
        "id": "623f7b0d-f9c1-5415-b35c-c8e6f26c6cb3",
        "ingested": "2026-12-01T18:58:02Z",
        "kind": "alert",
        "original": "{\"@timestamp\":\"2026-11-17T05:28:36.862140Z\",\"agent\":{\"build\":{\"original\":\"13.3.1192.0:13.0.12007.0:[34174 (20261117)]\"},\"type\":\"endpoint-security\",\"version\":\"13.3.1192.0\"},\"device\":{\"manufacturer\":\"VMware, Inc.\",\"model\":{\"name\":\"VMware7,1\"},\"serial_number\":\"VMware-42 0a 1b 2c 3d 4e 5f 60-71 82 93 a4 b5 c6 d7 e8\"},\"ecs\":{\"version\":\"8.17\"},\"eset\":{\"@type\":\"type.googleapis.com/ecs.eset.v1.IncidentIndicatorLog.EsetExtension\",\"correlation_id\":\"7e4a0c6b-3f8d-4b2e-1a9c-5d7f3b1e9a2c\",\"epc_instance\":{\"id\":\"3e9d1c7a-5b2f-4a8e-9c6d-1f0e2d3c4b5a\"},\"file\":{\"code_emulation_end_reasons\":[],\"code_signature\":{\"exists\":false,\"status\":\"none\",\"trusted\":false,\"valid\":false}},\"handling_status\":\"remediated\",\"host\":{\"group_path\":[\"All\",\"Lost \\u0026 found\"],\"id\":\"0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b\",\"network_isolated\":false},\"object_uri\":\"file:///C:/Users/alice.johnson/Desktop/eicar1.txt\",\"process\":{\"ancestors\":[],\"children\":[],\"integrity_level\":\"high\",\"loaded_libraries\":[],\"username\":\"EXAMPLE-HOST-01\\\\alice.johnson\"},\"remediation_actions\":[],\"scan\":{\"id\":\"virlog.dat\",\"scanner_version\":\"34174 (20261117)\"},\"severity\":\"Warning\",\"tenant_id\":\"6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8\",\"threat_category\":\"unspecified\",\"triggering_event\":{\"type\":\"FileCreated\"}},\"eset_metadata\":{\"correlation_id\":\"7e4a0c6b-3f8d-4b2e-1a9c-5d7f3b1e9a2c\",\"routing\":{\"shard_key\":\"3e9d1c7a-5b2f-4a8e-9c6d-1f0e2d3c4b5a\",\"tenant_id\":\"6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8\"},\"severity_level\":\"Warning\"},\"event\":{\"action\":\"file-cleaned\",\"category\":[\"malware\"],\"created\":\"2026-11-17T05:28:37.033579Z\",\"dataset\":\"eset.antivirus\",\"id\":\"623f7b0d-f9c1-5415-b35c-c8e6f26c6cb3\",\"ingested\":\"2026-11-17T05:35:11.765223800Z\",\"kind\":\"alert\",\"module\":\"eset\",\"outcome\":\"success\",\"provider\":\"Real-time file system protection\",\"reason\":\"Eicar - file:///C:/Users/alice.johnson/Desktop/eicar1.txt\",\"risk_score\":40,\"severity\":\"2\",\"type\":[\"deletion\"]},\"file\":{\"attributes\":[],\"code_signature\":{\"exists\":false,\"status\":\"none\",\"trusted\":false,\"valid\":false},\"directory\":\"C:\\\\Users\\\\alice.johnson\\\\Desktop\",\"extension\":\"txt\",\"hash\":{\"sha1\":\"A6C80CE949469CC86F6C22355F4D3BB8773FC634\",\"sha256\":\"8B3F191819931D1F2CEF7289239B5F77C00B079847B9C2636E56854D1E5EFF71\"},\"name\":\"eicar1.txt\",\"path\":\"C:\\\\Users\\\\alice.johnson\\\\Desktop\\\\eicar1.txt\",\"type\":\"file\"},\"host\":{\"architecture\":\"x86-64\",\"domain\":\"WORKGROUP\",\"hostname\":\"EXAMPLE-HOST-01\",\"id\":\"0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b\",\"ip\":[\"192.168.10.20\",\"2001:db8:a:0:1c2d:3e4f:5a6b:7c8d\",\"2001:db8:b:0:2d3e:4f5a:6b7c:8d9e\",\"fe80::3e4f:5a6b:7c8d:9eaf\"],\"mac\":[\"00-00-5E-00-53-01\"],\"name\":\"EXAMPLE-HOST-01\",\"os\":{\"name\":\"Microsoft Windows Server 2022 Standard Evaluation\",\"type\":\"windows\",\"version\":\"10.0.20348.2762\"},\"type\":\"server\"},\"ownerUuid\":\"6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8\",\"process\":{\"args\":[\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\"],\"args_count\":\"1\",\"command_line\":\"\\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\\" \",\"executable\":\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\",\"parent\":{\"args\":[\"C:\\\\Windows\\\\Explorer.EXE\"],\"args_count\":\"1\",\"command_line\":\"C:\\\\Windows\\\\Explorer.EXE\"},\"pid\":\"6712\",\"start\":\"2026-11-16T11:26:58.140858Z\",\"user\":{\"domain\":\"EXAMPLE-HOST-01\",\"id\":\"S-1-5-21-1004336348-1177238915-682003330-1001\",\"name\":\"alice.johnson\"}},\"related\":{\"hash\":[\"A6C80CE949469CC86F6C22355F4D3BB8773FC634\"],\"hosts\":[\"EXAMPLE-HOST-01\",\"WORKGROUP\"],\"ip\":[\"192.168.10.20\",\"2001:db8:a:0:1c2d:3e4f:5a6b:7c8d\",\"2001:db8:b:0:2d3e:4f5a:6b7c:8d9e\",\"fe80::3e4f:5a6b:7c8d:9eaf\"],\"user\":[\"alice.johnson\",\"EXAMPLE-HOST-01\\\\alice.johnson\",\"S-1-5-21-1004336348-1177238915-682003330-1001\"]},\"rule\":{\"author\":[],\"category\":\"Test file\",\"name\":\"Eicar\"},\"uuid\":\"623f7b0d-f9c1-5415-b35c-c8e6f26c6cb3\",\"volume\":{\"device_type\":\"Disk File System\",\"dos_name\":\"C:\",\"file_system_type\":\"NTFS\",\"removable\":false,\"size\":\"53012856832\"}}",
        "outcome": "success",
        "provider": "Real-time file system protection",
        "reason": "Eicar - file:///C:/Users/alice.johnson/Desktop/eicar1.txt",
        "risk_score": 40,
        "severity": 47,
        "type": [
            "deletion",
            "info"
        ]
    },
    "file": {
        "code_signature": {
            "exists": false,
            "status": "none",
            "trusted": false,
            "valid": false
        },
        "directory": "C:\\Users\\alice.johnson\\Desktop",
        "extension": "txt",
        "hash": {
            "sha1": "a6c80ce949469cc86f6c22355f4d3bb8773fc634",
            "sha256": "8b3f191819931d1f2cef7289239b5f77c00b079847b9c2636e56854d1e5eff71"
        },
        "name": "eicar1.txt",
        "path": "C:\\Users\\alice.johnson\\Desktop\\eicar1.txt",
        "type": "file"
    },
    "host": {
        "architecture": "x86-64",
        "domain": "WORKGROUP",
        "hostname": "EXAMPLE-HOST-01",
        "id": "0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b",
        "ip": [
            "192.168.10.20",
            "2001:db8:a:0:1c2d:3e4f:5a6b:7c8d",
            "2001:db8:b:0:2d3e:4f5a:6b7c:8d9e",
            "fe80::3e4f:5a6b:7c8d:9eaf"
        ],
        "mac": [
            "00-00-5E-00-53-01"
        ],
        "name": "example-host-01",
        "os": {
            "name": "Microsoft Windows Server 2022 Standard Evaluation",
            "type": "windows",
            "version": "10.0.20348.2762"
        },
        "type": "server"
    },
    "input": {
        "type": "cel"
    },
    "message": "Eicar - file:///C:/Users/alice.johnson/Desktop/eicar1.txt",
    "observer": {
        "product": "ESET PROTECT",
        "vendor": "ESET"
    },
    "organization": {
        "id": "6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e8"
    },
    "process": {
        "args": [
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        ],
        "args_count": 1,
        "command_line": "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" ",
        "executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "parent": {
            "args": [
                "C:\\Windows\\Explorer.EXE"
            ],
            "args_count": 1,
            "command_line": "C:\\Windows\\Explorer.EXE"
        },
        "pid": 6712,
        "start": "2026-11-16T11:26:58.140858Z",
        "user": {
            "id": "S-1-5-21-1004336348-1177238915-682003330-1001",
            "name": "alice.johnson"
        }
    },
    "related": {
        "hash": [
            "a6c80ce949469cc86f6c22355f4d3bb8773fc634",
            "8b3f191819931d1f2cef7289239b5f77c00b079847b9c2636e56854d1e5eff71"
        ],
        "hosts": [
            "example-host-01",
            "workgroup",
            "0b7e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b"
        ],
        "ip": [
            "192.168.10.20",
            "2001:db8:a:0:1c2d:3e4f:5a6b:7c8d",
            "2001:db8:b:0:2d3e:4f5a:6b7c:8d9e",
            "fe80::3e4f:5a6b:7c8d:9eaf"
        ],
        "user": [
            "alice.johnson",
            "EXAMPLE-HOST-01\\alice.johnson",
            "S-1-5-21-1004336348-1177238915-682003330-1001"
        ]
    },
    "rule": {
        "category": "Test file",
        "name": "Eicar"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "eset_protect-indicator"
    ],
    "volume": {
        "device_type": "Disk File System",
        "dos_name": "C:",
        "file_system_type": "NTFS",
        "removable": false,
        "size": 53012856832
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| email.attachments | A list of objects describing the attachment files sent along with an email message. | nested |
| eset_protect.indicator.active_directory |  | flattened |
| eset_protect.indicator.agent.build.original | Extended build information. | keyword |
| eset_protect.indicator.agent.ephemeral_id | Ephemeral identifier of this agent. | keyword |
| eset_protect.indicator.agent.id | Unique identifier of this agent. | keyword |
| eset_protect.indicator.agent.name | Custom name of the agent. | keyword |
| eset_protect.indicator.agent.type | Type of agent or integration that collected or observed the event. • endpoint-security—for endpoint protection data (ESET PROTECT) • endpoint-detection-response—for EDR data (ESET Inspect) | keyword |
| eset_protect.indicator.agent.version | Version of the agent. | keyword |
| eset_protect.indicator.aws |  | flattened |
| eset_protect.indicator.azure |  | flattened |
| eset_protect.indicator.dll.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.ecs.version | ECS version this event conforms to. | keyword |
| eset_protect.indicator.eset.aggregated_count | In certain cases if the same indicator was triggered during short time span, it produces only one document. This field contains number of how many indicators produced the specific document. | long |
| eset_protect.indicator.eset.correlation_id | Unique ID shared across multiple related indicators used for correlation of separate indicators. | keyword |
| eset_protect.indicator.eset.dll.code_emulation_end_reasons |  | keyword |
| eset_protect.indicator.eset.dll.code_signature.exists | Indicates whether a digital signature is present. | boolean |
| eset_protect.indicator.eset.dll.code_signature.status | The validation status of the digital signature, indicating whether it is trusted, invalid, or has another state. • trusted—signature trusted by ESET. • valid—signature trusted by OS. • adhoc—self-signed (macOS only). • none—no signature. • invalid —signature untrusted by OS, corrupted or revoked. • unknown—unable to determine whether a signature is present. • present—signature is present, but trust could not be verified. | keyword |
| eset_protect.indicator.eset.dll.code_signature.subject_name | Name of the entity (individual, organization, or publisher) that signed the file, as listed in the digital signature. | keyword |
| eset_protect.indicator.eset.dll.code_signature.trusted | Stores the trust status of the certificate chain. | boolean |
| eset_protect.indicator.eset.dll.code_signature.valid | Boolean to capture if the digital signature is verified against the binary content. | boolean |
| eset_protect.indicator.eset.dll.file_format | Format of executable file. | keyword |
| eset_protect.indicator.eset.dll.first_seen |  | date |
| eset_protect.indicator.eset.dll.hash.md5 | The MD5 hash of the file or data. | keyword |
| eset_protect.indicator.eset.dll.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.eset.dll.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.eset.dll.id | Unique identifier of the executable. | keyword |
| eset_protect.indicator.eset.dll.is_dynamically_linked_library | If true, the executable represents dynamically linked library. | boolean |
| eset_protect.indicator.eset.dll.last_nearmiss_time | The timestamp when the associated file or executable triggered an antivirus detection that was classified as a near miss (for example, similar to known malware but not enough to be confidently reported as malware). | date |
| eset_protect.indicator.eset.dll.livegrid_findings.age_days | The number of days since the executable was first seen in LiveGrid®. The number is rounded to the equivalent of the common time buckets: day, few days, week, month, half of the year, year, et cetera. | long |
| eset_protect.indicator.eset.dll.livegrid_findings.popularity | How many computers reported an executable to LiveGrid®. The interval is mapped to powers of ten: • 0.00 =\> 0 (not yet reported to LiveGrid®) • 0.09 =\> 10⁰ = 1 • 0.18 =\> 10¹ = 10 • 0.27 =\> 10² = 100 • et cetera | double |
| eset_protect.indicator.eset.dll.livegrid_findings.reputation | Number indicating how safe the executable is according to to LiveGrid®. The higher the number, the more trusted is the executable by LiveGrid®. •= 0.00 - malware or blacklisted •\<= 0.38 - potentially unwanted or unsafe •\>= 0.88 - prevalent clean files | double |
| eset_protect.indicator.eset.dll.marked_safe |  | boolean |
| eset_protect.indicator.eset.dll.name | The name of the executable, including the extension but without the directory path. | keyword |
| eset_protect.indicator.eset.dll.packer_name | Name of packer used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.dll.pe_internal_name | Internal name field from the executable metadata. | keyword |
| eset_protect.indicator.eset.dll.pe_is_native | If true, the executable is a Windows driver. | boolean |
| eset_protect.indicator.eset.dll.product_version | Product version field from the executable metadata. | keyword |
| eset_protect.indicator.eset.dll.sfx_name | Name of the SFX tool used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.dll.size | File size of the executable in bytes. | long |
| eset_protect.indicator.eset.dll.whitelist_type | Contains the type of whitelist. These whitelists are managed by ESET and are not user-configurable. | keyword |
| eset_protect.indicator.eset.epc_instance.id | GUID of the ESET PROTECT instance. | keyword |
| eset_protect.indicator.eset.executable.code_emulation_end_reasons |  | keyword |
| eset_protect.indicator.eset.executable.code_signature.exists | Indicates whether a digital signature is present. | boolean |
| eset_protect.indicator.eset.executable.code_signature.status | The validation status of the digital signature, indicating whether it is trusted, invalid, or has another state. • trusted—signature trusted by ESET. • valid—signature trusted by OS. • adhoc—self-signed (macOS only). • none—no signature. • invalid —signature untrusted by OS, corrupted or revoked. • unknown—unable to determine whether a signature is present. • present—signature is present, but trust could not be verified. | keyword |
| eset_protect.indicator.eset.executable.code_signature.subject_name | Name of the entity (individual, organization, or publisher) that signed the file, as listed in the digital signature. | keyword |
| eset_protect.indicator.eset.executable.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.eset.executable.code_signature.trusted | Stores the trust status of the certificate chain. | boolean |
| eset_protect.indicator.eset.executable.code_signature.valid | Boolean to capture if the digital signature is verified against the binary content. | boolean |
| eset_protect.indicator.eset.executable.file_format | Format of executable file. | keyword |
| eset_protect.indicator.eset.executable.first_seen |  | date |
| eset_protect.indicator.eset.executable.hash.md5 | The MD5 hash of the file or data. | keyword |
| eset_protect.indicator.eset.executable.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.eset.executable.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.eset.executable.id | Unique identifier of the executable. | keyword |
| eset_protect.indicator.eset.executable.is_dynamically_linked_library | If true, the executable represents dynamically linked library. | boolean |
| eset_protect.indicator.eset.executable.last_nearmiss_time | The timestamp when the associated file or executable triggered an antivirus detection that was classified as a near miss (for example, similar to known malware but not enough to be confidently reported as malware). | date |
| eset_protect.indicator.eset.executable.livegrid_findings.age_days | The number of days since the executable was first seen in LiveGrid®. The number is rounded to the equivalent of the common time buckets: day, few days, week, month, half of the year, year, et cetera. | long |
| eset_protect.indicator.eset.executable.livegrid_findings.popularity | How many computers reported an executable to LiveGrid®. The interval is mapped to powers of ten: • 0.00 =\> 0 (not yet reported to LiveGrid®) • 0.09 =\> 10⁰ = 1 • 0.18 =\> 10¹ = 10 • 0.27 =\> 10² = 100 • et cetera | double |
| eset_protect.indicator.eset.executable.livegrid_findings.reputation | Number indicating how safe the executable is according to to LiveGrid®. The higher the number, the more trusted is the executable by LiveGrid®. •= 0.00 - malware or blacklisted •\<= 0.38 - potentially unwanted or unsafe •\>= 0.88 - prevalent clean files | double |
| eset_protect.indicator.eset.executable.marked_safe |  | boolean |
| eset_protect.indicator.eset.executable.name | The name of the executable, including the extension but without the directory path. | keyword |
| eset_protect.indicator.eset.executable.packer_name | Name of packer used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.executable.pe_internal_name | Internal name field from the executable metadata. | keyword |
| eset_protect.indicator.eset.executable.pe_is_native | If true, the executable is a Windows driver. | boolean |
| eset_protect.indicator.eset.executable.product_version | Product version field from the executable metadata. | keyword |
| eset_protect.indicator.eset.executable.sfx_name | Name of the SFX tool used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.executable.size | File size of the executable in bytes. | long |
| eset_protect.indicator.eset.executable.whitelist_type | Contains the type of whitelist. These whitelists are managed by ESET and are not user-configurable. | keyword |
| eset_protect.indicator.eset.file.code_emulation_end_reasons |  | keyword |
| eset_protect.indicator.eset.file.code_signature.exists | Indicates whether a digital signature is present. | boolean |
| eset_protect.indicator.eset.file.code_signature.status | The validation status of the digital signature, indicating whether it is trusted, invalid, or has another state. • trusted—signature trusted by ESET. • valid—signature trusted by OS. • adhoc—self-signed (macOS only). • none—no signature. • invalid —signature untrusted by OS, corrupted or revoked. • unknown—unable to determine whether a signature is present. • present—signature is present, but trust could not be verified. | keyword |
| eset_protect.indicator.eset.file.code_signature.subject_name | Name of the entity (individual, organization, or publisher) that signed the file, as listed in the digital signature. | keyword |
| eset_protect.indicator.eset.file.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.eset.file.code_signature.trusted | Stores the trust status of the certificate chain. | boolean |
| eset_protect.indicator.eset.file.code_signature.valid | Boolean to capture if the digital signature is verified against the binary content. | boolean |
| eset_protect.indicator.eset.file.file_format | Format of executable file. | keyword |
| eset_protect.indicator.eset.file.first_seen |  | date |
| eset_protect.indicator.eset.file.hash.md5 | The MD5 hash of the file or data. | keyword |
| eset_protect.indicator.eset.file.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.eset.file.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.eset.file.id | Unique identifier of the executable. | keyword |
| eset_protect.indicator.eset.file.is_dynamically_linked_library | If true, the executable represents dynamically linked library. | boolean |
| eset_protect.indicator.eset.file.last_nearmiss_time | The timestamp when the associated file or executable triggered an antivirus detection that was classified as a near miss (for example, similar to known malware but not enough to be confidently reported as malware). | date |
| eset_protect.indicator.eset.file.livegrid_findings.age_days | The number of days since the executable was first seen in LiveGrid®. The number is rounded to the equivalent of the common time buckets: day, few days, week, month, half of the year, year, et cetera. | long |
| eset_protect.indicator.eset.file.livegrid_findings.popularity | How many computers reported an executable to LiveGrid®. The interval is mapped to powers of ten: • 0.00 =\> 0 (not yet reported to LiveGrid®) • 0.09 =\> 10⁰ = 1 • 0.18 =\> 10¹ = 10 • 0.27 =\> 10² = 100 • et cetera | double |
| eset_protect.indicator.eset.file.livegrid_findings.reputation | Number indicating how safe the executable is according to to LiveGrid®. The higher the number, the more trusted is the executable by LiveGrid®. •= 0.00 - malware or blacklisted •\<= 0.38 - potentially unwanted or unsafe •\>= 0.88 - prevalent clean files | double |
| eset_protect.indicator.eset.file.marked_safe |  | boolean |
| eset_protect.indicator.eset.file.name | The name of the executable, including the extension but without the directory path. | keyword |
| eset_protect.indicator.eset.file.packer_name | Name of packer used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.file.pe_internal_name | Internal name field from the executable metadata. | keyword |
| eset_protect.indicator.eset.file.pe_is_native | If true, the executable is a Windows driver. | boolean |
| eset_protect.indicator.eset.file.product_version | Product version field from the executable metadata. | keyword |
| eset_protect.indicator.eset.file.sfx_name | Name of the SFX tool used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.file.size | File size of the executable in bytes. | long |
| eset_protect.indicator.eset.file.whitelist_type | Contains the type of whitelist. These whitelists are managed by ESET and are not user-configurable. | keyword |
| eset_protect.indicator.eset.file_block_source | Identifies source system that added the file hash to a blocked executables list. • sandbox—the file hash was added as a result of ESET LiveGuard sandbox analysis • edr—the file hash was added by triggering an ESET Inspect rule. | keyword |
| eset_protect.indicator.eset.handling_status | Represents result of automated remediation as executed by ESET security product. • mitigated—partial immediate automated actions were taken to reduce the threat’s impact, but it has not been fully eliminated. Full resolution usually requires a system restart. • remediated—the threat has been completely and permanently resolved by the source system or automation or an automated process, indicating complete eradication and recovery to a secure state at the time of detection. • unhandled—the underlying artifact or observable has not been addressed, and no immediate or automated action was taken to contain, eradicate, or reduce its impact. This remains a high‑priority indicator requiring prompt human analysis, as the threat is still active and unimpeded. | keyword |
| eset_protect.indicator.eset.host.group_path | Lists the ESET PROTECT Admin Groups the device belongs to. The groups are ordered from the topmost one to the direct parent group of the host. | keyword |
| eset_protect.indicator.eset.host.id | Unique identifier for the host. Same as host.id. | keyword |
| eset_protect.indicator.eset.host.network_isolated | If true, the device is isolated from the network. | boolean |
| eset_protect.indicator.eset.network_communication_category | Categorization of indicators originating from eset.firewall dataset. | keyword |
| eset_protect.indicator.eset.object_uri | Original URI value as reported by ESET products. | wildcard |
| eset_protect.indicator.eset.object_uri.text | Multi-field of `eset_protect.indicator.eset.object_uri`. | match_only_text |
| eset_protect.indicator.eset.process.ancestors.end | End time of ancestor processes. | date |
| eset_protect.indicator.eset.process.ancestors.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.ancestors.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.ancestors.id | Unique identifiers of ancestors processes. | keyword |
| eset_protect.indicator.eset.process.ancestors.integrity_level | Integrity level of ancestor processes. | keyword |
| eset_protect.indicator.eset.process.ancestors.name | Process names of the ancestor processes. | keyword |
| eset_protect.indicator.eset.process.ancestors.pid | Process identifiers of the ancestor processes. | long |
| eset_protect.indicator.eset.process.ancestors.start | Start time of ancestor processes. | date |
| eset_protect.indicator.eset.process.ancestors.subprocesses_count | Number of processes spawned from the ancestor process. | long |
| eset_protect.indicator.eset.process.ancestors.terminated | Termination status of the ancestor process. | boolean |
| eset_protect.indicator.eset.process.children.end | End time of children processes. | date |
| eset_protect.indicator.eset.process.children.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.children.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.children.id | Unique identifiers of children processes. | keyword |
| eset_protect.indicator.eset.process.children.integrity_level | Integrity level of children processes. | keyword |
| eset_protect.indicator.eset.process.children.name | Process names of children processes. | keyword |
| eset_protect.indicator.eset.process.children.pid | Process identifiers of children processes. | long |
| eset_protect.indicator.eset.process.children.start | Start time of children processes. | date |
| eset_protect.indicator.eset.process.children.subprocesses_count | Number of processes spawned from the child process. | long |
| eset_protect.indicator.eset.process.children.terminated | Termination status of children processes. | boolean |
| eset_protect.indicator.eset.process.dns_query_count | Number of DNS queries made by the process. | long |
| eset_protect.indicator.eset.process.dropped_executable_count | Number of dropped executables by the process. | long |
| eset_protect.indicator.eset.process.executable.code_emulation_end_reasons |  | keyword |
| eset_protect.indicator.eset.process.executable.code_signature.exists | Indicates whether a digital signature is present. | boolean |
| eset_protect.indicator.eset.process.executable.code_signature.status | The validation status of the digital signature, indicating whether it is trusted, invalid, or has another state. • trusted—signature trusted by ESET. • valid—signature trusted by OS. • adhoc—self-signed (macOS only). • none—no signature. • invalid —signature untrusted by OS, corrupted or revoked. • unknown—unable to determine whether a signature is present. • present—signature is present, but trust could not be verified. | keyword |
| eset_protect.indicator.eset.process.executable.code_signature.subject_name | Name of the entity (individual, organization, or publisher) that signed the file, as listed in the digital signature. | keyword |
| eset_protect.indicator.eset.process.executable.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.eset.process.executable.code_signature.trusted | Stores the trust status of the certificate chain. | boolean |
| eset_protect.indicator.eset.process.executable.code_signature.valid | Boolean to capture if the digital signature is verified against the binary content. | boolean |
| eset_protect.indicator.eset.process.executable.file_format | Format of executable file. | keyword |
| eset_protect.indicator.eset.process.executable.first_seen |  | date |
| eset_protect.indicator.eset.process.executable.hash.md5 | The MD5 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.executable.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.executable.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.executable.id | Unique identifier of the executable. | keyword |
| eset_protect.indicator.eset.process.executable.is_dynamically_linked_library | If true, the executable represents dynamically linked library. | boolean |
| eset_protect.indicator.eset.process.executable.last_nearmiss_time | The timestamp when the associated file or executable triggered an antivirus detection that was classified as a near miss (for example, similar to known malware but not enough to be confidently reported as malware). | date |
| eset_protect.indicator.eset.process.executable.livegrid_findings.age_days | The number of days since the executable was first seen in LiveGrid®. The number is rounded to the equivalent of the common time buckets: day, few days, week, month, half of the year, year, et cetera. | long |
| eset_protect.indicator.eset.process.executable.livegrid_findings.popularity | How many computers reported an executable to LiveGrid®. The interval is mapped to powers of ten: • 0.00 =\> 0 (not yet reported to LiveGrid®) • 0.09 =\> 10⁰ = 1 • 0.18 =\> 10¹ = 10 • 0.27 =\> 10² = 100 • et cetera | double |
| eset_protect.indicator.eset.process.executable.livegrid_findings.reputation | Number indicating how safe the executable is according to to LiveGrid®. The higher the number, the more trusted is the executable by LiveGrid®. •= 0.00 - malware or blacklisted •\<= 0.38 - potentially unwanted or unsafe •\>= 0.88 - prevalent clean files | double |
| eset_protect.indicator.eset.process.executable.marked_safe |  | boolean |
| eset_protect.indicator.eset.process.executable.name | The name of the executable, including the extension but without the directory path. | keyword |
| eset_protect.indicator.eset.process.executable.packer_name | Name of packer used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.process.executable.pe_internal_name | Internal name field from the executable metadata. | keyword |
| eset_protect.indicator.eset.process.executable.pe_is_native | If true, the executable is a Windows driver. | boolean |
| eset_protect.indicator.eset.process.executable.product_version | Product version field from the executable metadata. | keyword |
| eset_protect.indicator.eset.process.executable.sfx_name | Name of the SFX tool used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.process.executable.size | File size of the executable in bytes. | long |
| eset_protect.indicator.eset.process.executable.whitelist_type | Contains the type of whitelist. These whitelists are managed by ESET and are not user-configurable. | keyword |
| eset_protect.indicator.eset.process.http_request_count | Number of HTTP requests made by the process. | long |
| eset_protect.indicator.eset.process.id | Unique identifier of the process. | keyword |
| eset_protect.indicator.eset.process.integrity_level | Integrity level of the process. | keyword |
| eset_protect.indicator.eset.process.livegrid_findings.age_days | The number of days since the executable was first seen in LiveGrid®. The number is rounded to the equivalent of the common time buckets: day, few days, week, month, half of the year, year, et cetera. | long |
| eset_protect.indicator.eset.process.livegrid_findings.popularity | How many computers reported an executable to LiveGrid®. The interval is mapped to powers of ten: • 0.00 =\> 0 (not yet reported to LiveGrid®) • 0.09 =\> 10⁰ = 1 • 0.18 =\> 10¹ = 10 • 0.27 =\> 10² = 100 • et cetera | double |
| eset_protect.indicator.eset.process.livegrid_findings.reputation | Number indicating how safe the executable is according to to LiveGrid®. The higher the number, the more trusted is the executable by LiveGrid®. •= 0.00 - malware or blacklisted •\<= 0.38 - potentially unwanted or unsafe •\>= 0.88 - prevalent clean files | double |
| eset_protect.indicator.eset.process.lnk_path | Specifies the full file system path to the Windows shortcut (.lnk) file that was used to launch the process. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.code_emulation_end_reasons |  | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.code_signature.exists | Indicates whether a digital signature is present. | boolean |
| eset_protect.indicator.eset.process.loaded_libraries.code_signature.status | The validation status of the digital signature, indicating whether it is trusted, invalid, or has another state. • trusted—signature trusted by ESET. • valid—signature trusted by OS. • adhoc—self-signed (macOS only). • none—no signature. • invalid —signature untrusted by OS, corrupted or revoked. • unknown—unable to determine whether a signature is present. • present—signature is present, but trust could not be verified. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.code_signature.subject_name | Name of the entity (individual, organization, or publisher) that signed the file, as listed in the digital signature. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.code_signature.trusted | Stores the trust status of the certificate chain. | boolean |
| eset_protect.indicator.eset.process.loaded_libraries.code_signature.valid | Boolean to capture if the digital signature is verified against the binary content. | boolean |
| eset_protect.indicator.eset.process.loaded_libraries.file_format | Format of executable file. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.first_seen |  | date |
| eset_protect.indicator.eset.process.loaded_libraries.hash.md5 | The MD5 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.id | Unique identifier of the executable. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.is_dynamically_linked_library | If true, the executable represents dynamically linked library. | boolean |
| eset_protect.indicator.eset.process.loaded_libraries.last_nearmiss_time | The timestamp when the associated file or executable triggered an antivirus detection that was classified as a near miss (for example, similar to known malware but not enough to be confidently reported as malware). | date |
| eset_protect.indicator.eset.process.loaded_libraries.livegrid_findings.age_days | The number of days since the executable was first seen in LiveGrid®. The number is rounded to the equivalent of the common time buckets: day, few days, week, month, half of the year, year, et cetera. | long |
| eset_protect.indicator.eset.process.loaded_libraries.livegrid_findings.popularity | How many computers reported an executable to LiveGrid®. The interval is mapped to powers of ten: • 0.00 =\> 0 (not yet reported to LiveGrid®) • 0.09 =\> 10⁰ = 1 • 0.18 =\> 10¹ = 10 • 0.27 =\> 10² = 100 • et cetera | double |
| eset_protect.indicator.eset.process.loaded_libraries.livegrid_findings.reputation | Number indicating how safe the executable is according to to LiveGrid®. The higher the number, the more trusted is the executable by LiveGrid®. •= 0.00 - malware or blacklisted •\<= 0.38 - potentially unwanted or unsafe •\>= 0.88 - prevalent clean files | double |
| eset_protect.indicator.eset.process.loaded_libraries.marked_safe |  | boolean |
| eset_protect.indicator.eset.process.loaded_libraries.name | The name of the executable, including the extension but without the directory path. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.packer_name | Name of packer used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.pe_internal_name | Internal name field from the executable metadata. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.pe_is_native | If true, the executable is a Windows driver. | boolean |
| eset_protect.indicator.eset.process.loaded_libraries.product_version | Product version field from the executable metadata. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.sfx_name | Name of the SFX tool used to create the executable as identified by ESET. | keyword |
| eset_protect.indicator.eset.process.loaded_libraries.size | File size of the executable in bytes. | long |
| eset_protect.indicator.eset.process.loaded_libraries.whitelist_type | Contains the type of whitelist. These whitelists are managed by ESET and are not user-configurable. | keyword |
| eset_protect.indicator.eset.process.logon_id | Windows logon session ID under which a process is running. | keyword |
| eset_protect.indicator.eset.process.marked_compromised | If true, the process was marked as compromised by a rule with action MarkAsCompromised. | boolean |
| eset_protect.indicator.eset.process.modified_file_count | Number of files modified by the process. | long |
| eset_protect.indicator.eset.process.modified_registry_count | Number of Windows Registry keys modified by the process. | long |
| eset_protect.indicator.eset.process.network_connection_count | Number of network connections established by the process. | long |
| eset_protect.indicator.eset.process.sent_bytes | Number of bytes sent through network connections by the process. | long |
| eset_protect.indicator.eset.process.spawned_child_process_count | Number of processes spawned from the process. | long |
| eset_protect.indicator.eset.process.threat_detection_performance_excluded | When true, the process is excluded from ESET Endpoint Security threat detection due to a configured performance exclusion. | boolean |
| eset_protect.indicator.eset.process.username | Stores the concatenated user.domain and user.name in the format domain\username, representing the account under which the process is executed. | keyword |
| eset_protect.indicator.eset.remediation_actions.created | The timestamp indicating when the remediation action was executed. | date |
| eset_protect.indicator.eset.remediation_actions.id | Unique ID of the remediation action. | keyword |
| eset_protect.indicator.eset.remediation_actions.name | Name of the remediation action performed by EDR (ESET Inspect). For more details see the Rules Guide Actions section. | keyword |
| eset_protect.indicator.eset.remediation_actions.outcome | Indicates the result of the remediation action. | keyword |
| eset_protect.indicator.eset.scan.id | Identifier of on-demand scan. On-access scans do not have IDs. | keyword |
| eset_protect.indicator.eset.scan.scanner_version | Version of ESET scanning engine or module that detected or reported the event. | keyword |
| eset_protect.indicator.eset.severity | Textual representation of event.severity field. Based on event.risk_score field. • 1–39 =\> Informational (1) • 40–69 =\> Warning (2) • 70-100 =\> Threat (3) | keyword |
| eset_protect.indicator.eset.tenant_id | Identifies destination tenant in multi-tenant deployment. | keyword |
| eset_protect.indicator.eset.test_only |  | boolean |
| eset_protect.indicator.eset.threat_category | Categorization of indicators originating from eset.antivirus dataset and eset.blockedfile if file_block_source is set to sandbox. | keyword |
| eset_protect.indicator.eset.triggering_event.argument | A context‑specific value associated with the event defined in eset.triggering_event.type. This field contains the primary object or parameter relevant to the event—for example, the file path, process path, registry key, network address, or other resource on which the event occurred. | wildcard |
| eset_protect.indicator.eset.triggering_event.argument.text | Multi-field of `eset_protect.indicator.eset.triggering_event.argument`. | match_only_text |
| eset_protect.indicator.eset.triggering_event.data | Arbitrary non-schematic, event-type dependent structured data. | flattened |
| eset_protect.indicator.eset.triggering_event.id | Unique ID of the triggering event. | keyword |
| eset_protect.indicator.eset.triggering_event.type | Type of the triggering event based on observed behavior. | keyword |
| eset_protect.indicator.eset.web_threat_category | Categorization of indicators originating from eset.blockedurl dataset. | keyword |
| eset_protect.indicator.event.dataset | Name of the dataset that the event belongs to. This value is typically used to group related events from the same source or integration. | keyword |
| eset_protect.indicator.event.ingested | Represents timestamp when the event arrived to the ESET PROTECT console. | date |
| eset_protect.indicator.event.module | Identifies the name of the integration that generated the event. This field is used to group events by their source. | keyword |
| eset_protect.indicator.event.original |  | keyword |
| eset_protect.indicator.event.severity | Numeric value representing the severity of the event as provided by the event source. | long |
| eset_protect.indicator.file.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.fortinet |  | flattened |
| eset_protect.indicator.gcp |  | flattened |
| eset_protect.indicator.metadata.correlation_id | Unique ID used across multiple related indicators used for correlation of separate events. | keyword |
| eset_protect.indicator.metadata.routing.region | Geographic region where tenant is hosted. | keyword |
| eset_protect.indicator.metadata.routing.shard_key |  | keyword |
| eset_protect.indicator.metadata.routing.tenant_id | Identifies destination tenant in multi-tenant deployment. • In MSP scenarios: represents the managed customer's tenant UUID • In direct deployments: same as root customer.id | keyword |
| eset_protect.indicator.metadata.severity_level | Derived from numeric event.severity of the event according to event source and normalized to one of the three allowed levels. | keyword |
| eset_protect.indicator.metadata.test_only |  | boolean |
| eset_protect.indicator.network.iana_number | IANA Protocol Number Standardized list of protocols. | keyword |
| eset_protect.indicator.network.transport | Underlying transport protocol. In OSI model this is equivalent of Transport layer. | keyword |
| eset_protect.indicator.okta |  | flattened |
| eset_protect.indicator.paloalto |  | flattened |
| eset_protect.indicator.process.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.process.group.domain | Name of the directory the group is a member of. | keyword |
| eset_protect.indicator.process.group_leader.code_signature.digest_algorithm | The hashing algorithm used to sign the process. | keyword |
| eset_protect.indicator.process.group_leader.code_signature.exists | Indicates whether a digital signature is present. | boolean |
| eset_protect.indicator.process.group_leader.code_signature.signing_id | Identifier associated with the entity that signed the file. Only populated when data originates from ESET Inspect on macOS devices. | keyword |
| eset_protect.indicator.process.group_leader.code_signature.status | The validation status of the digital signature, indicating whether it is trusted, invalid, or has another state. • trusted—signature trusted by ESET. • valid—signature trusted by OS. • adhoc—self-signed (macOS only). • none—no signature. • invalid —signature untrusted by OS, corrupted or revoked. • unknown—unable to determine whether a signature is present. • present—signature is present, but trust could not be verified. | keyword |
| eset_protect.indicator.process.group_leader.code_signature.subject_name | Name of the entity (individual, organization, or publisher) that signed the file, as listed in the digital signature. | keyword |
| eset_protect.indicator.process.group_leader.code_signature.team_id | Identifier assigned to the development team that signed the file. Only populated when data originates from ESET Inspect on macOS devices. | keyword |
| eset_protect.indicator.process.group_leader.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.process.group_leader.code_signature.timestamp | Date and time when the code signature was generated and signed. | date |
| eset_protect.indicator.process.group_leader.code_signature.trusted | Stores the trust status of the certificate chain. | boolean |
| eset_protect.indicator.process.group_leader.code_signature.valid | Boolean to capture if the digital signature is verified against the binary content. | boolean |
| eset_protect.indicator.process.group_leader.hash.md5 | The MD5 hash of the file or data. | keyword |
| eset_protect.indicator.process.group_leader.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.process.group_leader.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.process.parent.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.process.parent.responsible.entity_id | Unique identifier for the process. | keyword |
| eset_protect.indicator.process.parent.responsible.pid | Process id. | long |
| eset_protect.indicator.process.parent.responsible.start | The time the process started. | date |
| eset_protect.indicator.process.responsible.args | Array of process arguments. | keyword |
| eset_protect.indicator.process.responsible.args_count | Length of the process.args array. | long |
| eset_protect.indicator.process.responsible.code_signature.digest_algorithm | The hashing algorithm used to sign the process. | keyword |
| eset_protect.indicator.process.responsible.code_signature.exists | Indicates whether a digital signature is present. | boolean |
| eset_protect.indicator.process.responsible.code_signature.signing_id | Identifier associated with the entity that signed the file. Only populated when data originates from ESET Inspect on macOS devices. | keyword |
| eset_protect.indicator.process.responsible.code_signature.status | The validation status of the digital signature, indicating whether it is trusted, invalid, or has another state. • trusted—signature trusted by ESET. • valid—signature trusted by OS. • adhoc—self-signed (macOS only). • none—no signature. • invalid —signature untrusted by OS, corrupted or revoked. • unknown—unable to determine whether a signature is present. • present—signature is present, but trust could not be verified. | keyword |
| eset_protect.indicator.process.responsible.code_signature.subject_name | Name of the entity (individual, organization, or publisher) that signed the file, as listed in the digital signature. | keyword |
| eset_protect.indicator.process.responsible.code_signature.team_id | Identifier assigned to the development team that signed the file. Only populated when data originates from ESET Inspect on macOS devices. | keyword |
| eset_protect.indicator.process.responsible.code_signature.thumbprint_sha1 | Certificate SHA-1 hash that uniquely identifies the code signer. | keyword |
| eset_protect.indicator.process.responsible.code_signature.timestamp | Date and time when the code signature was generated and signed. | date |
| eset_protect.indicator.process.responsible.code_signature.trusted | Stores the trust status of the certificate chain. | boolean |
| eset_protect.indicator.process.responsible.code_signature.valid | Boolean to capture if the digital signature is verified against the binary content. | boolean |
| eset_protect.indicator.process.responsible.command_line | Full command line that started the process. | wildcard |
| eset_protect.indicator.process.responsible.command_line.text | Multi-field of `eset_protect.indicator.process.responsible.command_line`. | match_only_text |
| eset_protect.indicator.process.responsible.entity_id | Unique identifier for the process. | keyword |
| eset_protect.indicator.process.responsible.executable | Absolute path to the process executable. | keyword |
| eset_protect.indicator.process.responsible.hash.md5 | The MD5 hash of the file or data. | keyword |
| eset_protect.indicator.process.responsible.hash.sha1 | The SHA1 hash of the file or data. | keyword |
| eset_protect.indicator.process.responsible.hash.sha256 | The SHA256 hash of the file or data. | keyword |
| eset_protect.indicator.process.responsible.interactive | Whether the process is connected to an interactive shell. | boolean |
| eset_protect.indicator.process.responsible.name | Process name. | keyword |
| eset_protect.indicator.process.responsible.pid | Process id. | long |
| eset_protect.indicator.process.responsible.start | The time the process started. | date |
| eset_protect.indicator.process.user.changes.domain | Domain or realm the user belongs to. | keyword |
| eset_protect.indicator.process.user.changes.full_name | User’s full name, if available. | keyword |
| eset_protect.indicator.process.user.changes.id | Unique identifier of the user. | keyword |
| eset_protect.indicator.process.user.changes.name | The username or account name. | keyword |
| eset_protect.indicator.process.user.domain | Domain or realm the user belongs to. | keyword |
| eset_protect.indicator.process.user.email | User email address. | keyword |
| eset_protect.indicator.process.user.full_name | User’s full name, if available. | keyword |
| eset_protect.indicator.process.user.group.domain | Name of the directory the group is a member of. | keyword |
| eset_protect.indicator.process.user.group.id | Unique identifier for the group on the system/platform. | keyword |
| eset_protect.indicator.process.user.group.name | Name of the group. | keyword |
| eset_protect.indicator.process.user.target.domain | Domain or realm the user belongs to. | keyword |
| eset_protect.indicator.process.user.target.full_name | User’s full name, if available. | keyword |
| eset_protect.indicator.process.user.target.id | Unique identifier of the user. | keyword |
| eset_protect.indicator.process.user.target.name | The username or account name. | keyword |
| eset_protect.indicator.threat.enrichments.indicator.id | The ID of the indicator used by this threat to conduct behavior commonly modeled using MITRE ATT&CK®. This field can have multiple values to allow for the identification of the same indicator across systems that use different ID formats. | keyword |
| eset_protect.indicator.uuid | Unique identifier of the entity. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.offset | Log offset. | long |
| threat.enrichments | A list of associated indicators objects enriching the event, and the context of that association/enrichment. | nested |

