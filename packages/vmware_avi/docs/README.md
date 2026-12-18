# VMware NSX Advanced Load Balancer (Avi) Integration

The VMware NSX Advanced Load Balancer (Avi) integration receives, over syslog:

- **Application logs** streamed by the Service Engines (one JSON document per request): virtual service, client and server addresses,
  method, URI, host, response code, sizes, latency and the **WAF** verdict with the matched CRS rules.
- **Controller events** sent by a syslog *alert action*: virtual service and pool health (`VS_DOWN`, ...), configuration changes with the
  user and client address, and system events.

This brings load-balancer and WAF visibility into Elastic without the external Python scripts referenced in elastic/integrations#15133.

## What you can do with it

- Monitor WAF blocks and the CRS rules that fired per virtual service.
- Investigate HTTP traffic per client, URI and response code.
- Track virtual service health and configuration changes.

## Data streams

- **`log`**: Avi application (WAF) logs and controller events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

NSX Advanced Load Balancer / Avi 22.x and later with log streaming to syslog (JSON) and syslog alert actions.

## Setup

1. **Application logs**: in the Avi Controller open the virtual service **Analytics profile**, enable **Log streaming** (external logs),
   choose **Syslog**, JSON format, and set the address of your Elastic Agent and the port of this integration (default 9026).
2. **Events**: go to **Operations > Notifications > Syslog**, create a syslog notification pointing to the Elastic Agent, then reference it
   in an **Alert Action** used by the alert configurations you need (system events, config changes, VS/pool health).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **VMware NSX Advanced Load Balancer (Avi)** and select it.
3. Click **Add VMware NSX Advanced Load Balancer (Avi)**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

Avi application (WAF) logs and controller events.

An example event for `log` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:01.123Z",
    "agent": {
        "ephemeral_id": "13fe5317-f83b-4bba-ba2e-a7c7a7dad944",
        "id": "bcbff375-57cb-409d-90df-383108e9294e",
        "name": "elastic-agent-73633",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "vmware_avi.log",
        "namespace": "92676",
        "type": "logs"
    },
    "destination": {
        "ip": "203.0.113.50"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "bcbff375-57cb-409d-90df-383108e9294e",
        "snapshot": false,
        "version": "9.4.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "web",
            "network"
        ],
        "dataset": "vmware_avi.log",
        "id": "14211",
        "ingested": "2026-12-16T16:25:46Z",
        "kind": "alert",
        "module": "vmware_avi",
        "original": "<134>1 2026-12-01T10:00:01.123Z avi-se-01 avi - - - {\"adf\":false,\"virtualservice\":\"virtualservice-1f2e3d4c-0000-4000-8000-000000000001\",\"vs_name\":\"vs-shop\",\"vs_ip\":\"203.0.113.50\",\"client_ip\":\"198.51.100.5\",\"client_src_port\":51234,\"server_ip\":\"10.10.1.21\",\"server_name\":\"web-01\",\"method\":\"POST\",\"uri_path\":\"/login.php\",\"uri_query\":\"id=1%27or%271\",\"host\":\"shop.example.com\",\"protocol\":\"HTTP/1.1\",\"response_code\":403,\"request_length\":812,\"response_length\":1420,\"total_time\":12,\"user_agent\":\"sqlmap/1.8\",\"report_timestamp\":\"2026-12-01T10:00:01.123456Z\",\"log_id\":14211,\"significance\":\"Request blocked by WAF\",\"waf_log\":{\"status\":\"REJECTED\",\"latency_request_header_phase\":120,\"allowlist_configured\":false,\"rule_logs\":[{\"rule_id\":\"942100\",\"rule_name\":\"SQL Injection Attack Detected via libinjection\",\"phase\":\"REQUEST_HEADER\",\"rule_group\":\"CRS_942_Application_Attack_SQLi\"}]}}",
        "outcome": "failure",
        "reason": "Request blocked by WAF",
        "type": [
            "access",
            "denied"
        ]
    },
    "http": {
        "request": {
            "bytes": 812,
            "method": "POST"
        },
        "response": {
            "bytes": 1420,
            "status_code": 403
        }
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.19.0.3:53486"
        },
        "syslog": {
            "priority": 134
        }
    },
    "observer": {
        "product": "NSX Advanced Load Balancer",
        "type": "load-balancer",
        "vendor": "VMware"
    },
    "related": {
        "ip": [
            "198.51.100.5",
            "203.0.113.50",
            "10.10.1.21"
        ]
    },
    "rule": {
        "id": "942100",
        "name": "SQL Injection Attack Detected via libinjection"
    },
    "server": {
        "ip": "10.10.1.21"
    },
    "service": {
        "name": "vs-shop"
    },
    "source": {
        "ip": "198.51.100.5",
        "port": 51234
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "vmware_avi-log"
    ],
    "url": {
        "domain": "shop.example.com",
        "path": "/login.php",
        "query": "id=1%27or%271"
    },
    "user_agent": {
        "original": "sqlmap/1.8"
    },
    "vmware_avi": {
        "log": {
            "adf": false,
            "client_ip": "198.51.100.5",
            "client_src_port": 51234,
            "host": "shop.example.com",
            "log_id": "14211",
            "method": "POST",
            "protocol": "HTTP/1.1",
            "report_timestamp": "2026-12-01T10:00:01.123Z",
            "request_length": 812,
            "response_code": 403,
            "response_length": 1420,
            "server_ip": "10.10.1.21",
            "server_name": "web-01",
            "significance": "Request blocked by WAF",
            "total_time": 12,
            "type": "application",
            "uri_path": "/login.php",
            "uri_query": "id=1%27or%271",
            "user_agent": "sqlmap/1.8",
            "virtualservice": "virtualservice-1f2e3d4c-0000-4000-8000-000000000001",
            "vs_ip": "203.0.113.50",
            "vs_name": "vs-shop",
            "waf_log": {
                "allowlist_configured": false,
                "latency_request_header_phase": 120,
                "rule_logs": {
                    "phase": "REQUEST_HEADER",
                    "rule_group": "CRS_942_Application_Attack_SQLi",
                    "rule_id": "942100",
                    "rule_name": "SQL Injection Attack Detected via libinjection"
                },
                "status": "REJECTED"
            }
        }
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
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| vmware_avi.log.adf | Adf as reported by NSX Advanced Load Balancer. | boolean |
| vmware_avi.log.client_ip | Client ip as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.client_src_port | Client src port as reported by NSX Advanced Load Balancer. | long |
| vmware_avi.log.context | Context as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.event_description | Event description as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.event_details | Event-specific details. | flattened |
| vmware_avi.log.event_id | Event id as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.host | Host as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.internal | Internal as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.log_id | Log id as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.method | Method as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.module | Module as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.obj_name | Obj name as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.obj_type | Obj type as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.obj_uuid | Obj uuid as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.protocol | Protocol as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.report_timestamp | Report timestamp as reported by NSX Advanced Load Balancer. | date |
| vmware_avi.log.request_length | Request length as reported by NSX Advanced Load Balancer. | long |
| vmware_avi.log.response_code | Response code as reported by NSX Advanced Load Balancer. | long |
| vmware_avi.log.response_length | Response length as reported by NSX Advanced Load Balancer. | long |
| vmware_avi.log.server_ip | Server ip as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.server_name | Server name as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.significance | Significance as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.tenant | Tenant as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.total_time | Total time as reported by NSX Advanced Load Balancer. | long |
| vmware_avi.log.type | Kind of record: `application` (request log) or `event` (controller event). | keyword |
| vmware_avi.log.uri_path | Uri path as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.uri_query | Uri query as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.user_agent | User agent as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.virtualservice | Virtualservice as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.vs_ip | Vs ip as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.vs_name | Vs name as reported by NSX Advanced Load Balancer. | keyword |
| vmware_avi.log.waf_log.allowlist_configured | Allowlist configured as reported by NSX Advanced Load Balancer. | boolean |
| vmware_avi.log.waf_log.latency_request_header_phase | Latency request header phase as reported by NSX Advanced Load Balancer. | long |
| vmware_avi.log.waf_log.rule_logs | WAF rules that matched the request. | flattened |
| vmware_avi.log.waf_log.status | WAF verdict (PASSED, FLAGGED, REJECTED). | keyword |

