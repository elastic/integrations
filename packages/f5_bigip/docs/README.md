# F5 BIG-IP

## Overview

The [F5 BIG-IP](https://www.f5.com/products/big-ip-services) integration allows users to monitor LTM, AFM, APM, ASM, AVR, System Information, iHealth Information, BOT, and DOS activity. F5 BIG-IP covers software and hardware designed around application availability, access control, and security solutions.

Use the F5 BIG-IP integration to collect and parse data from F5 BIG-IP using **telemetry streaming** or **native syslog**, then visualize that data in Kibana. For **LTM, AFM, APM, ASM (WAF), AVR, System Information, and iHealth Information**, the **log** data stream expects **JSON** telemetry. **Bot Defense and DoS** events on that stream are not parsed through that JSON category path: they must appear in the raw log as **key=value** fields. Native syslog-ng, ASM logging-profile, High-Speed Logging (HSL), and syslog-formatted files are collected by the **syslog** data stream over TCP, UDP, or filestream.

The F5 BIG-IP integration can be used in the following modes to collect data:
- **HTTP Endpoint mode** - F5 BIG-IP pushes logs directly to an HTTP endpoint hosted by users’ Elastic Agent.
- **AWS S3 polling mode** - F5 BIG-IP writes data to S3 and Elastic Agent polls the S3 bucket by listing its contents and reading new files.
- **AWS S3 SQS mode** - F5 BIG-IP writes data to S3, S3 pushes a new object notification to SQS, Elastic Agent receives the notification from SQS, and then reads the S3 object. Multiple Agents can be used in this mode.
- **TCP/UDP syslog mode** - F5 BIG-IP pushes native syslog to an Elastic Agent listener (syslog-ng remote logging, ASM logging profile, or HSL).
- **Filestream syslog mode** - Elastic Agent tails syslog-formatted files on a collector host (for example a central syslog cluster). Do not install Elastic Agent on BIG-IP.

For example, users can use the data from this integration to analyze the traffic that passes through their F5 BIG-IP network.

## Data streams

The F5 BIG-IP integration collects two log data streams:

- **log** — telemetry streaming JSON (HTTP Endpoint, AWS S3, or JSON/key=value files).
- **syslog** — native syslog over TCP or UDP, or syslog-formatted files.

**Logs** help users to keep a record of events happening on the network.
The `log` data stream includes events related to network traffic from telemetry streaming. See more details in the [logs examples documentation](https://clouddocs.f5.com/products/extensions/f5-telemetry-streaming/latest/output-example.html). Most routed log types use the `telemetryEventCategory` field in JSON; Bot Defense and DoS use the **key=value** log format described above instead of that category.

The `syslog` data stream parses mixed native syslog from syslog-ng, ASM logging profiles, and HSL, including LTM errdefs, audit, APM (BSD syslog and RFC5424 HSL with F5 structured data), ASM KV/CEF/CSV, AFM Field-List/RFC5424, Bot Defense, L7 DoS, and request logging.

This integration targets the event types mentioned below:

- **LTM** provides the platform for creating virtual servers, performance, service, protocol, authentication, and security profiles to define and shape users’ application traffic. For more information, refer to the link [here](https://www.f5.com/products/big-ip-services/local-traffic-manager).
- **AFM** is designed to reduce the hardware and extra hops required when ADC's are paired with traditional firewalls and helps to protect traffic destined for the user's data center. For more information, refer to the link [here](https://www.f5.com/products/security/advanced-firewall-manager).
- **APM** provides federation, SSO, application access policies, and secure web tunneling and allows granular access to users' various applications, virtualized desktop environments, or just go full VPN tunnel. For more information, refer to the link [here](https://www.f5.com/products/security/access-policy-manager).
- **ASM** is F5's web application firewall (WAF) solution. It allows users to tailor acceptable and expected application behavior on a per-application basis. For more information, refer to the link [here](https://www.f5.com/pdf/products/big-ip-application-security-manager-overview.pdf). **ASM request/security events** arrive as JSON telemetry on the `log` stream (`telemetryEventCategory: ASM`) or as native syslog KV, CEF, and CSV on the `syslog` stream.
- **BOT and DOS** (Bot Defense and distributed DoS) are supported when the forwarded message uses the **key=value** logging shape the ingest pipeline expects (`device_product="Application Security Module"` with comma-separated fields for many Bot events, or `device_product=ASM` with semicolon-separated fields for many DoS events). That is different from JSON routed only by `telemetryEventCategory`. For more information on BOT, refer to the knowledge base article [here](https://my.f5.com/manage/s/article/K17680287). For more information on DOS, refer to the article [here](https://my.f5.com/manage/s/article/K75699030).
- **AVR** provides detailed charts and graphs to give users more insight into the performance of web applications, with detailed views on HTTP and TCP stats, as well as system performance (CPU, memory, etc.). For more information, refer to the link [here](https://clouddocs.f5.com/training/community/analytics/html/class1/class1.html).
- **System Information** provides the system information that F5 BIG-IP Telemetry Streaming collects. For more information, refer to the documentation [here](https://clouddocs.f5.com/products/extensions/f5-telemetry-streaming/latest/output-example.html#system-information).
- **iHealth Information** highlights vulnerability and importance, potentially leading to memory exhaustion if exploited. It also directs to a solution article for further details and specifies unaffected F5 products. For more information, refer to the documentation [here](https://clouddocs.f5.com/products/extensions/f5-telemetry-streaming/latest/output-example.html#ihealth-information-request).

## Requirements

Elasticsearch is needed to store and search data, and Kibana is needed for visualizing and managing it. You can use our hosted Elasticsearch Service on Elastic Cloud, which is recommended, or self-manage the Elastic Stack on your hardware.

The reference link for requirements of telemetry streaming is [here](https://clouddocs.f5.com/products/extensions/f5-telemetry-streaming/latest/prereqs.html).

The reference link for requirements of Application Services 3(AS3) Extension is [here](https://clouddocs.f5.com/products/extensions/f5-appsvcs-extension/latest/userguide/prereqs.html).

This module has been tested against `F5 BIG-IP version 16.1.0`, `Telemetry Streaming version 1.32.0` and `AS3 version 3.40.0`.

## Setup

### To collect LTM, AFM, APM, ASM, AVR, System Information and iHealth Information data from F5 BIG-IP, the user has to configure modules in F5 BIG-IP as per the requirements.

To set up the F5 BIG-IP environment, users can use the BIG-IP system browser-based Configuration Utility or the command line tools that are provided. For more information related to the configuration of F5 BIG-IP servers, refer to F5 support website [here](https://support.f5.com/csp/knowledge-center/software).

### Configuration of Telemetry Streaming in F5

For downloading and installing Telemetry Streaming, refer to the link [here](https://clouddocs.f5.com/products/extensions/f5-telemetry-streaming/latest/installation.html).

Telemetry Streaming will send logs in the JSON format to the destination. Telemetry Streaming is compatible with **BIG-IP versions 13.0 and later**. Users have to prepare F5 servers for it and set up the Telemetry Streaming Consumer.

To use telemetry streaming, user have to send **POST** request on `https://<BIG-IP>/mgmt/shared/telemetry/declare` for declaration.

Sample declaration to set up Telemetry Streaming Consumer(Generic_HTTP) is as follows:
```
{
    "class": "Telemetry",
       "My_System": {
        "class": "Telemetry_System",
        "systemPoller": {
            "interval": <INTERVAL>
        }
    },
    "My_Listener": {
        "class": "Telemetry_Listener",
        "port": 6514
    },
    "My_Consumer": {
        "class": "Telemetry_Consumer",
        "type": "Generic_HTTP",
        "host": "<HOST-IP>",
        "protocol": "http",
        "port": <PORT>,
        "path": "/",
        "method": "POST",
        "headers": [
            {
                "name": "content-type",
                "value": "application/json"
            }
        ],
        "outputMode": "processed"
    }
}
```
For more information related to Generic HTTP consumers, refer to the link [here](https://clouddocs.f5.com/products/extensions/f5-telemetry-streaming/latest/setting-up-consumer.html#generic-http).

To set up TLS client authentication in Generic HTTP consumer, refer to the link [here](https://clouddocs.f5.com/products/extensions/f5-telemetry-streaming/latest/declarations.html#generic-http-consumer-with-tls-client-authentication).

Sample declaration to set up Telemetry Streaming Consumer(AWS_S3) is as follows:
```
{
    "class": "Telemetry",
    "My_System": {
        "class": "Telemetry_System",
        "systemPoller": {
            "interval": <INTERVAL>
        }
    },
    "My_Listener": {
        "class": "Telemetry_Listener",
        "port": 6514
    },
    "My_Consumer": {
        "class": "Telemetry_Consumer",
        "type": "AWS_S3",
        "region": "<AWS_REGION>",
        "bucket": "<BUCKET_NAME>",
        "username": "<ACCESS_KEY_ID>",
        "passphrase": {
            "cipherText": "<SECRET_ACCESS_KEY>"
        }
    }
}
```
F5 BIG-IP modules named LTM, AFM, ASM, and APM are not configured by Telemetry Streaming, they must be configured with AS3 or another method. Reference link for setup AS3 extension in F5 BIG-IP is [here](https://clouddocs.f5.com/products/extensions/f5-appsvcs-extension/latest/).

To configure logging using AS3, refer to the link [here](https://clouddocs.f5.com/products/extensions/f5-telemetry-streaming/latest/event-listener.html?highlight=as3#configure-logging-using-as3).

### To collect data from AWS S3 Bucket, follow the below steps:
- Create an Amazon S3 bucket. Refer to the link [here](https://docs.aws.amazon.com/AmazonS3/latest/userguide/create-bucket-overview.html).
- The default value of the "Bucket List Prefix" is listed below. However, the user can set the parameter "Bucket List Prefix" according to the requirement.


  | Data Stream Name  | Bucket List Prefix                                                |
  | ----------------- | ----------------------------------------------------------------- |
  | Log               | `<Bucket list prefix which has been created in AWS S3>`           |

### To collect data from AWS SQS, follow the below steps:
1. If data forwarding to an AWS S3 Bucket hasn't been configured, then first set up an AWS S3 Bucket as mentioned in the above documentation.
2. To set up an SQS queue, follow "Step 1: Create an Amazon SQS queue" mentioned in the [Documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ways-to-add-notification-config-to-bucket.html).
  - While creating an SQS Queue, please provide the same bucket ARN that has been generated after creating an AWS S3 Bucket.
3. Set up event notifications for an S3 bucket. Follow this [link](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-event-notifications.html).
  - Users have to set the prefix parameter the same as the S3 Bucket List Prefix as created earlier. (for example, `log/` for a log data stream.)
  - Select the event type as s3:ObjectCreated:*, select the destination type SQS Queue, and select the queue that has been created in Step 2.

**Note**:
  - Credentials for the above AWS S3 and SQS input types should be configured using the [link](https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-input-aws-s3.html#aws-credentials-config).
  - Data collection via AWS S3 Bucket and AWS SQS are mutually exclusive in this case.

### Enabling the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. In the "Search for integrations" search bar, type **F5 BIG-IP**.
3. Click on **F5 BIG-IP** integration from the search results.
4. Click on the **Add F5 BIG-IP** button to add F5 BIG-IP integration.
5. Enable the Integration to collect logs via AWS S3, HTTP endpoint, TCP/UDP syslog, or syslog-formatted files.

### To collect native syslog from F5 BIG-IP

BIG-IP is the syslog **client**. Elastic Agent is the **server**. Set F5 `remote-port` / HSL pool member port / ASM logging-profile port to the Fleet **Listen Port**. The GUI **System > Logs > Configuration > Remote Logging** path is UDP only; TCP requires a syslog-ng `include`, an ASM logging profile, or HSL (HSL protocol default is TCP).

- Prefer an unprivileged Agent port such as **9514**. Binding 514 on the Agent requires elevated privileges.
- Use listen address `0.0.0.0` (or the interface IP) to receive remote BIG-IP traffic. The default `localhost` only receives local traffic.
- Native BIG-IP syslog-ng and HSL do not implement TLS (`tls()` is a no-op). Leave the TCP **SSL Configuration** empty unless traffic is terminated on an F5 encrypting virtual server or a syslog relay.
- syslog-ng destinations must be on the management network or route domain 0. Destinations outside RD0 need HSL.
- Do not install Elastic Agent on BIG-IP (F5 does not support third-party software on TMOS).
- The existing `log` filestream input is for Telemetry Streaming JSON / Bot-DoS key=value files. Point syslog files at the **syslog** filestream input instead.
- If both UDP and TCP syslog are enabled on the same Agent, use two ports (typically **9514** UDP and **9515** TCP). Elastic Agent cannot bind both inputs on one port.

Do not also list the same remote IP under syslog-ng `remote-servers` when using a TCP `include` (that duplicates UDP+TCP). After changes, `tmsh save /sys config` and ConfigSync on HA. Set `local-ip` per HA member (it is not synced).

BSD timestamps (`MMM dd HH:mm:ss`) have no zone. The **Timezone Offset** setting (`tz_offset`, default `UTC`) is stored on `event.timezone` and used to parse those stamps. Set an IANA zone (for example `America/New_York`) or a UTC offset (for example `-05:00`) to interpret device-local time. The Filebeat timezone ID `Local` is not valid for Elasticsearch date parsing and is treated as UTC.

Reference: F5 [K13080](https://my.f5.com/manage/s/article/K13080), [K000137310](https://my.f5.com/manage/s/article/K000137310), [K000159057](https://my.f5.com/manage/s/article/K000159057), and [Configuring Remote High-Speed Logging](https://techdocs.f5.com/en-us/bigip-16-0-0/external-monitoring-of-big-ip-systems-implementations/configuring-remote-high-speed-logging.html).

## Logs Reference

### log

This is the `log` dataset.

#### Example

An example event for `log` looks as following:

```json
{
    "@timestamp": "2018-11-19T22:34:40.000Z",
    "agent": {
        "ephemeral_id": "3099a106-bbe7-493d-8276-649af083fc0a",
        "id": "3693530a-b7dc-4d5b-859d-50eaf05e6612",
        "name": "elastic-agent-53456",
        "type": "filebeat",
        "version": "8.16.5"
    },
    "client": {
        "geo": {
            "city_name": "London",
            "continent_name": "Europe",
            "country_iso_code": "GB",
            "country_name": "United Kingdom",
            "location": {
                "lat": 51.5142,
                "lon": -0.0931
            },
            "region_iso_code": "GB-ENG",
            "region_name": "England"
        },
        "ip": "81.2.69.142",
        "port": 49804
    },
    "data_stream": {
        "dataset": "f5_bigip.log",
        "namespace": "62205",
        "type": "logs"
    },
    "destination": {
        "geo": {
            "city_name": "London",
            "continent_name": "Europe",
            "country_iso_code": "GB",
            "country_name": "United Kingdom",
            "location": {
                "lat": 51.5142,
                "lon": -0.0931
            },
            "region_iso_code": "GB-ENG",
            "region_name": "England"
        },
        "ip": "81.2.69.142",
        "port": 80
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "3693530a-b7dc-4d5b-859d-50eaf05e6612",
        "snapshot": false,
        "version": "8.16.5"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "network"
        ],
        "dataset": "f5_bigip.log",
        "ingested": "2025-10-28T12:38:26Z",
        "kind": "alert",
        "original": "{\"application\":\"app.app\",\"attack_type\":\"Detection Evasion\",\"blocking_exception_reason\":\"test\",\"captcha_result\":\"not_received\",\"date_time\":\"2018-11-19 22:34:40\",\"dest_ip\":\"81.2.69.142\",\"dest_port\":\"80\",\"device_id\":\"12bdca32\",\"fragment\":\"test_Fragment\",\"geo_location\":\"US\",\"hostname\":\"hostname\",\"http_class_name\":\"/Common/abc/test\",\"ip_address_intelligence\":\"host1\",\"ip_client\":\"81.2.69.142\",\"management_ip_address\":\"81.2.69.142\",\"management_ip_address_2\":\"81.2.69.144\",\"method\":\"GET\",\"policy_apply_date\":\"2018-11-19 22:17:57\",\"policy_name\":\"/Common/abc\",\"protocol\":\"HTTP\",\"query_string\":\"name=abc\",\"request\":\"GET /admin/.\",\"request_status\":\"blocked\",\"response_code\":\"0\",\"route_domain\":\"example.com\",\"session_id\":\"abc123abcd\",\"severity\":\"Critical\",\"sig_ids\":\"abc12bcd\",\"sig_names\":\"Sig_Name\",\"src_port\":\"49804\",\"staged_sig_ids\":\"abc23121bc\",\"staged_sig_names\":\"test_name\",\"staged_threat_campaign_names\":\"test\",\"sub_violations\":\"Evasion technique detected:Directory traversals\",\"support_id\":\"123456789\",\"telemetryEventCategory\":\"ASM\",\"tenant\":\"Common\",\"threat_campaign_names\":\"threat\",\"uri\":\"/directory/file\",\"username\":\"test User\",\"violation_rating\":\"3\",\"violations\":\"Evasion technique detected\",\"virus_name\":\"test Virus\",\"web_application_name\":\"/Common/abc\",\"websocket_direction\":\"test\",\"websocket_message_type\":\"test\",\"x_forwarded_for_header_value\":\"81.2.69.144\"}",
        "type": [
            "info"
        ]
    },
    "f5_bigip": {
        "log": {
            "application": {
                "name": "app.app"
            },
            "attack": {
                "type": "Detection Evasion"
            },
            "blocking_exception_reason": "test",
            "captcha_result": "not_received",
            "client": {
                "ip": "81.2.69.142"
            },
            "date_time": "2018-11-19T22:34:40.000Z",
            "dest": {
                "ip": "81.2.69.142",
                "port": 80
            },
            "device": {
                "id": "12bdca32"
            },
            "fragment": "test_Fragment",
            "geo": {
                "location": "US"
            },
            "hostname": "hostname",
            "http": {
                "class_name": "/Common/abc/test"
            },
            "ip_address_intelligence": "host1",
            "management": {
                "ip_address": "81.2.69.142",
                "ip_address_2": "81.2.69.144"
            },
            "method": "GET",
            "policy": {
                "apply_date": "2018-11-19T22:17:57.000Z",
                "name": "/Common/abc"
            },
            "protocol": "HTTP",
            "query": {
                "string": "name=abc"
            },
            "request": {
                "detail": "GET /admin/.",
                "status": "blocked"
            },
            "response": {
                "code": 0
            },
            "route_domain": "example.com",
            "session": {
                "id": "abc123abcd"
            },
            "severity": {
                "name": "Critical"
            },
            "sig": {
                "ids": "abc12bcd",
                "names": "Sig_Name"
            },
            "src": {
                "port": 49804
            },
            "staged": {
                "sig": {
                    "ids": "abc23121bc",
                    "names": "test_name"
                },
                "threat_campaign_names": "test"
            },
            "sub_violations": "Evasion technique detected:Directory traversals",
            "support": {
                "id": "123456789"
            },
            "telemetry": {
                "event": {
                    "category": "ASM"
                }
            },
            "tenant": "Common",
            "threat_campaign_names": "threat",
            "uri": "/directory/file",
            "username": "test User",
            "violation": {
                "rating": 3
            },
            "violations": "Evasion technique detected",
            "virus_name": "test Virus",
            "web_application_name": "/Common/abc",
            "websocket": {
                "direction": "test",
                "message_type": "test"
            },
            "x_forwarded_for_header_value": [
                "81.2.69.144"
            ]
        }
    },
    "host": {
        "geo": {
            "country_iso_code": "US"
        },
        "id": "12bdca32",
        "name": "hostname"
    },
    "http": {
        "request": {
            "method": "GET"
        }
    },
    "input": {
        "type": "http_endpoint"
    },
    "log": {
        "level": "critical"
    },
    "network": {
        "application": "app.app",
        "protocol": "http"
    },
    "observer": {
        "product": "Application Security Module",
        "vendor": "F5"
    },
    "related": {
        "hosts": [
            "hostname",
            "12bdca32"
        ],
        "ip": [
            "81.2.69.142",
            "81.2.69.144"
        ],
        "user": [
            "test User"
        ]
    },
    "server": {
        "geo": {
            "city_name": "London",
            "continent_name": "Europe",
            "country_iso_code": "GB",
            "country_name": "United Kingdom",
            "location": {
                "lat": 51.5142,
                "lon": -0.0931
            },
            "region_iso_code": "GB-ENG",
            "region_name": "England"
        },
        "ip": "81.2.69.142",
        "port": 80
    },
    "source": {
        "geo": {
            "city_name": "London",
            "continent_name": "Europe",
            "country_iso_code": "GB",
            "country_name": "United Kingdom",
            "location": {
                "lat": 51.5142,
                "lon": -0.0931
            },
            "region_iso_code": "GB-ENG",
            "region_name": "England"
        },
        "ip": "81.2.69.142",
        "port": 49804
    },
    "tags": [
        "preserve_original_event",
        "preserve_duplicate_custom_fields",
        "forwarded",
        "f5_bigip-log"
    ],
    "user": {
        "name": "test User"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| aws.s3.bucket.arn | The AWS S3 bucket ARN. | keyword |
| aws.s3.bucket.name | The AWS S3 bucket name. | keyword |
| aws.s3.object.key | The AWS S3 Object key. | keyword |
| cloud.image.id | Image ID for the cloud instance. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| f5_bigip.log.abandoned_conns |  | long |
| f5_bigip.log.accept_fails |  | long |
| f5_bigip.log.accepts |  | long |
| f5_bigip.log.access.policy_result |  | keyword |
| f5_bigip.log.access.profile |  | keyword |
| f5_bigip.log.acl.policy.name |  | keyword |
| f5_bigip.log.acl.policy.type |  | keyword |
| f5_bigip.log.acl.rule.name |  | keyword |
| f5_bigip.log.acl.rule.uuid |  | keyword |
| f5_bigip.log.action |  | keyword |
| f5_bigip.log.active_conns |  | double |
| f5_bigip.log.actual_mitigation_action.reason |  | keyword |
| f5_bigip.log.actual_mitigation_action.value |  |  |
| f5_bigip.log.additional_bot_signatures |  | keyword |
| f5_bigip.log.afm_state |  | keyword |
| f5_bigip.log.aggr_interval |  | long |
| f5_bigip.log.anomalies |  | keyword |
| f5_bigip.log.anomaly_categories |  | keyword |
| f5_bigip.log.apm_state |  | keyword |
| f5_bigip.log.application.display_name |  | keyword |
| f5_bigip.log.application.name |  | keyword |
| f5_bigip.log.application.response.max_time |  | long |
| f5_bigip.log.application.response.min_time |  | long |
| f5_bigip.log.application.response.time |  | long |
| f5_bigip.log.application_name |  | keyword |
| f5_bigip.log.asm_attack_signatures.\*.create_date_time |  | object |
| f5_bigip.log.asm_attack_signatures.\*.filename |  | object |
| f5_bigip.log.asm_state |  | keyword |
| f5_bigip.log.attack.count |  | long |
| f5_bigip.log.attack.id |  | keyword |
| f5_bigip.log.attack.mitigation_name |  | keyword |
| f5_bigip.log.attack.trigger_name |  | keyword |
| f5_bigip.log.attack.type |  | keyword |
| f5_bigip.log.attack.vector_name |  | keyword |
| f5_bigip.log.bad_actor.detection.avg |  | long |
| f5_bigip.log.bad_actor.drops |  | long |
| f5_bigip.log.bad_actor.events |  | long |
| f5_bigip.log.bad_actor.mitigation.max |  | long |
| f5_bigip.log.bad_actor.mitigation.min |  | long |
| f5_bigip.log.base_mac |  | keyword |
| f5_bigip.log.bigip_management.ip |  | ip |
| f5_bigip.log.bigip_management.ip2 |  | ip |
| f5_bigip.log.bigip_management.ip_2 |  | ip |
| f5_bigip.log.blocking_exception_reason |  | keyword |
| f5_bigip.log.bot_name |  | keyword |
| f5_bigip.log.bot_signature.category |  | keyword |
| f5_bigip.log.bot_signature.value |  | keyword |
| f5_bigip.log.browser_actual_verification_action.reason |  | keyword |
| f5_bigip.log.browser_actual_verification_action.value |  | keyword |
| f5_bigip.log.browser_configured_verification_action |  | keyword |
| f5_bigip.log.browser_name |  | keyword |
| f5_bigip.log.browser_verification_status |  | keyword |
| f5_bigip.log.bytes.in |  | long |
| f5_bigip.log.bytes.out |  | long |
| f5_bigip.log.bytes.total |  | long |
| f5_bigip.log.callback_url |  | keyword |
| f5_bigip.log.captcha_result |  | keyword |
| f5_bigip.log.captcha_status |  | keyword |
| f5_bigip.log.chassis_id |  | keyword |
| f5_bigip.log.class |  | keyword |
| f5_bigip.log.classification_reason |  | keyword |
| f5_bigip.log.client.ip |  | ip |
| f5_bigip.log.client.ip_geo_location |  | keyword |
| f5_bigip.log.client.ip_route_domain |  | keyword |
| f5_bigip.log.client.latency.hit_count |  | long |
| f5_bigip.log.client.latency.max |  | long |
| f5_bigip.log.client.latency.total |  | long |
| f5_bigip.log.client.port |  | long |
| f5_bigip.log.client.request_uri |  | keyword |
| f5_bigip.log.client.type |  | keyword |
| f5_bigip.log.client_side.network.latency |  | long |
| f5_bigip.log.client_side.network.max_latency |  | long |
| f5_bigip.log.client_side.network.min_latency |  | long |
| f5_bigip.log.client_ttfb.hit_count |  | long |
| f5_bigip.log.client_ttfb.max |  | long |
| f5_bigip.log.client_ttfb.min |  | long |
| f5_bigip.log.client_ttfb.value |  | long |
| f5_bigip.log.compression_method |  | keyword |
| f5_bigip.log.concurrent.connections.avg |  | long |
| f5_bigip.log.concurrent.connections.health |  | long |
| f5_bigip.log.concurrent.connections.max |  | long |
| f5_bigip.log.concurrent.users.max |  | long |
| f5_bigip.log.config_ready |  | keyword |
| f5_bigip.log.config_sync_succeeded |  | boolean |
| f5_bigip.log.configuration_date_time |  | date |
| f5_bigip.log.configured_mitigation_action.reason |  | keyword |
| f5_bigip.log.configured_mitigation_action.value |  | keyword |
| f5_bigip.log.connections_performance.\*.average |  | object |
| f5_bigip.log.connections_performance.\*.current |  | object |
| f5_bigip.log.connections_performance.\*.max |  | object |
| f5_bigip.log.context.name |  | keyword |
| f5_bigip.log.context.type |  | keyword |
| f5_bigip.log.continent |  | keyword |
| f5_bigip.log.conviction_traps |  | keyword |
| f5_bigip.log.cookie |  | keyword |
| f5_bigip.log.country |  | keyword |
| f5_bigip.log.country_code |  | keyword |
| f5_bigip.log.cpu.analysis_plane.avg |  | long |
| f5_bigip.log.cpu.avg |  | long |
| f5_bigip.log.cpu.control_plane.avg |  | long |
| f5_bigip.log.cpu.data_plane.avg |  | long |
| f5_bigip.log.cpu.health |  | long |
| f5_bigip.log.cpu_value |  | long |
| f5_bigip.log.credential_stuffing_lookup_result |  | keyword |
| f5_bigip.log.date_time |  | date |
| f5_bigip.log.description |  | keyword |
| f5_bigip.log.dest.fqdn |  | keyword |
| f5_bigip.log.dest.ip |  | ip |
| f5_bigip.log.dest.ipint_categories |  | keyword |
| f5_bigip.log.dest.port |  | long |
| f5_bigip.log.dest.vlan |  | keyword |
| f5_bigip.log.dest.zone |  | keyword |
| f5_bigip.log.destination.ip |  | ip |
| f5_bigip.log.destination.port |  | long |
| f5_bigip.log.detection.avg |  | long |
| f5_bigip.log.device.blade |  | keyword |
| f5_bigip.log.device.id |  | keyword |
| f5_bigip.log.device.product |  | keyword |
| f5_bigip.log.device.vendor |  | keyword |
| f5_bigip.log.device.version |  | keyword |
| f5_bigip.log.device_id.action |  | keyword |
| f5_bigip.log.device_id.status |  | keyword |
| f5_bigip.log.diagnostics.action |  | keyword |
| f5_bigip.log.diagnostics.cve_ids |  | keyword |
| f5_bigip.log.diagnostics.header |  | keyword |
| f5_bigip.log.diagnostics.importance |  | keyword |
| f5_bigip.log.diagnostics.name |  | keyword |
| f5_bigip.log.diagnostics.solution.id |  | keyword |
| f5_bigip.log.diagnostics.solution.value |  | keyword |
| f5_bigip.log.diagnostics.summary |  | keyword |
| f5_bigip.log.diagnostics.version.fix |  | keyword |
| f5_bigip.log.diagnostics.version.maintenance |  | keyword |
| f5_bigip.log.diagnostics.version.major |  | keyword |
| f5_bigip.log.diagnostics.version.minor |  | keyword |
| f5_bigip.log.diagnostics.version.point |  | keyword |
| f5_bigip.log.disk_latency.\*.per_util |  | object |
| f5_bigip.log.disk_latency.\*.r/s |  | object |
| f5_bigip.log.disk_latency.\*.w/s |  | object |
| f5_bigip.log.disk_storage.\*.1024_blocks |  | object |
| f5_bigip.log.disk_storage.\*.capacity_float |  | object |
| f5_bigip.log.dos.attack.detection_mode |  | keyword |
| f5_bigip.log.dos.attack.event |  | keyword |
| f5_bigip.log.dos.attack.id |  | keyword |
| f5_bigip.log.dos.attack.latency |  | keyword |
| f5_bigip.log.dos.attack.name |  | keyword |
| f5_bigip.log.dos.attack.tps |  | keyword |
| f5_bigip.log.dos.baseline.latency |  | keyword |
| f5_bigip.log.dos.baseline.tps |  | keyword |
| f5_bigip.log.dos.baseline.traffic_percent |  | keyword |
| f5_bigip.log.dos.current_traffic_percent |  | keyword |
| f5_bigip.log.dos.dropped_requests_count |  | long |
| f5_bigip.log.dos.incoming_requests_count |  | long |
| f5_bigip.log.dos.mobile_app.client_type |  | keyword |
| f5_bigip.log.dos.mobile_app.display_name |  | keyword |
| f5_bigip.log.dos.mobile_app.version |  | keyword |
| f5_bigip.log.dos.profile_name |  | keyword |
| f5_bigip.log.dos_detection.condition |  | keyword |
| f5_bigip.log.dos_detection.threshold |  | keyword |
| f5_bigip.log.dos_mitigate_to_threshold |  | keyword |
| f5_bigip.log.dos_mitigation.action |  | keyword |
| f5_bigip.log.dos_mitigation.reason |  | keyword |
| f5_bigip.log.dos_mitigation.threshold |  | long |
| f5_bigip.log.drop_reason |  | keyword |
| f5_bigip.log.dst.geo |  | keyword |
| f5_bigip.log.enforced_by |  | keyword |
| f5_bigip.log.enforcement_action |  | keyword |
| f5_bigip.log.entity |  | keyword |
| f5_bigip.log.eoc.timestamp |  | date |
| f5_bigip.log.epoch_time |  | date |
| f5_bigip.log.errdefs.msg_name |  | keyword |
| f5_bigip.log.errdefs.msgno |  | keyword |
| f5_bigip.log.event.id |  | keyword |
| f5_bigip.log.event.source |  | keyword |
| f5_bigip.log.event.timestamp |  | date |
| f5_bigip.log.events.total |  | long |
| f5_bigip.log.expired_conns |  | long |
| f5_bigip.log.failed_conns |  | long |
| f5_bigip.log.failover_color |  | keyword |
| f5_bigip.log.failover_status |  | keyword |
| f5_bigip.log.flow.id |  | keyword |
| f5_bigip.log.fragment |  | keyword |
| f5_bigip.log.geo.code |  | keyword |
| f5_bigip.log.geo.country |  | keyword |
| f5_bigip.log.geo.info |  | keyword |
| f5_bigip.log.geo.location |  | keyword |
| f5_bigip.log.global_bigiq_conf |  | keyword |
| f5_bigip.log.gtm_config_time |  | date |
| f5_bigip.log.hardware_drops |  | long |
| f5_bigip.log.headers |  | keyword |
| f5_bigip.log.hit_count |  | long |
| f5_bigip.log.hostname |  | keyword |
| f5_bigip.log.http.cache_control |  | keyword |
| f5_bigip.log.http.class_name |  | keyword |
| f5_bigip.log.http.connection |  | keyword |
| f5_bigip.log.http.content_type |  | keyword |
| f5_bigip.log.http.host |  | keyword |
| f5_bigip.log.http.method |  | keyword |
| f5_bigip.log.http.other_headers |  | keyword |
| f5_bigip.log.http.path |  | keyword |
| f5_bigip.log.http.pragma |  | keyword |
| f5_bigip.log.http.protocol_indication |  | keyword |
| f5_bigip.log.http.referrer |  | keyword |
| f5_bigip.log.http.request |  | keyword |
| f5_bigip.log.http.request_host |  | ip |
| f5_bigip.log.http.status |  | keyword |
| f5_bigip.log.http.uri |  | keyword |
| f5_bigip.log.http.url |  | keyword |
| f5_bigip.log.http.user_agent |  | keyword |
| f5_bigip.log.http.version |  | keyword |
| f5_bigip.log.human_behaviour |  | keyword |
| f5_bigip.log.hw.cookie_valid |  | long |
| f5_bigip.log.imei |  | keyword |
| f5_bigip.log.ip_address_intelligence |  | keyword |
| f5_bigip.log.ip_protocol |  | keyword |
| f5_bigip.log.ip_reputation |  | keyword |
| f5_bigip.log.ip_route_domain |  | keyword |
| f5_bigip.log.ip_with_route_domain |  | keyword |
| f5_bigip.log.is_attacking_ip |  | boolean |
| f5_bigip.log.is_internal_activity |  | boolean |
| f5_bigip.log.is_mobile_device |  | boolean |
| f5_bigip.log.is_truncated |  | keyword |
| f5_bigip.log.is_trunct |  | keyword |
| f5_bigip.log.jailbroken_or_rooted_device |  | keyword |
| f5_bigip.log.last_afm_deploy |  | date |
| f5_bigip.log.last_asm_change |  | date |
| f5_bigip.log.latency_histogram |  | keyword |
| f5_bigip.log.license_ready |  | keyword |
| f5_bigip.log.likely_false_positive_sig_ids |  | keyword |
| f5_bigip.log.listener |  | keyword |
| f5_bigip.log.location |  | keyword |
| f5_bigip.log.login_result |  | keyword |
| f5_bigip.log.ltm_config_time |  | date |
| f5_bigip.log.machine_id |  | keyword |
| f5_bigip.log.management.ip_address |  | ip |
| f5_bigip.log.management.ip_address_2 |  | ip |
| f5_bigip.log.marketing_name |  | keyword |
| f5_bigip.log.max_active_conns |  | long |
| f5_bigip.log.memory.avg |  | long |
| f5_bigip.log.memory.health |  | long |
| f5_bigip.log.memory_value |  | long |
| f5_bigip.log.method |  | keyword |
| f5_bigip.log.mgmt_ip |  | ip |
| f5_bigip.log.micro_service.hostname |  | keyword |
| f5_bigip.log.micro_service.matched_wildcard_url |  | keyword |
| f5_bigip.log.micro_service.name |  | keyword |
| f5_bigip.log.micro_service.type |  | keyword |
| f5_bigip.log.microservice |  | keyword |
| f5_bigip.log.mitigation.max |  | long |
| f5_bigip.log.mitigation.min |  | long |
| f5_bigip.log.mobile_application.name |  | keyword |
| f5_bigip.log.mobile_application.version |  | keyword |
| f5_bigip.log.mobile_in_emulation_mode |  | keyword |
| f5_bigip.log.mobile_is_app |  | keyword |
| f5_bigip.log.module |  | keyword |
| f5_bigip.log.network.protocol |  | keyword |
| f5_bigip.log.network_interfaces |  | flattened |
| f5_bigip.log.new_conns |  | long |
| f5_bigip.log.new_request_status |  | keyword |
| f5_bigip.log.node |  | ip |
| f5_bigip.log.node_port |  | long |
| f5_bigip.log.object_tags_list |  | keyword |
| f5_bigip.log.operation.id |  | keyword |
| f5_bigip.log.osname |  | keyword |
| f5_bigip.log.partition |  | keyword |
| f5_bigip.log.partition_name |  | keyword |
| f5_bigip.log.password_hash_prefix |  | keyword |
| f5_bigip.log.platform_id |  | keyword |
| f5_bigip.log.policy.apply_date |  | date |
| f5_bigip.log.policy.name |  | keyword |
| f5_bigip.log.pool.ip |  | ip |
| f5_bigip.log.pool.ip_route_domain |  | keyword |
| f5_bigip.log.pool.port |  | long |
| f5_bigip.log.previous.action |  | keyword |
| f5_bigip.log.previous.initiated_action.status |  | keyword |
| f5_bigip.log.previous.initiated_action.value |  | keyword |
| f5_bigip.log.previous.request_date_time |  | date |
| f5_bigip.log.previous.requests_status |  | date |
| f5_bigip.log.previous.support_id |  | keyword |
| f5_bigip.log.profile.name |  | keyword |
| f5_bigip.log.profile_name |  | keyword |
| f5_bigip.log.protocol |  | keyword |
| f5_bigip.log.protocol_info |  | keyword |
| f5_bigip.log.provision_ready |  | keyword |
| f5_bigip.log.provisioning |  | flattened |
| f5_bigip.log.query.name |  | keyword |
| f5_bigip.log.query.sam_account_name |  | keyword |
| f5_bigip.log.query.string |  | keyword |
| f5_bigip.log.query.type |  | keyword |
| f5_bigip.log.query.user_name |  | keyword |
| f5_bigip.log.query.user_principle_name |  | keyword |
| f5_bigip.log.reason |  | keyword |
| f5_bigip.log.reported_entity_type |  | keyword |
| f5_bigip.log.reputation |  | keyword |
| f5_bigip.log.req.elapsed_time |  | long |
| f5_bigip.log.req.start_time |  | date |
| f5_bigip.log.request.accept |  | keyword |
| f5_bigip.log.request.cache_control |  | keyword |
| f5_bigip.log.request.connection |  | keyword |
| f5_bigip.log.request.date_time |  | date |
| f5_bigip.log.request.detail |  | keyword |
| f5_bigip.log.request.duration |  | long |
| f5_bigip.log.request.duration_hit_count |  | long |
| f5_bigip.log.request.host |  | keyword |
| f5_bigip.log.request.max_duration |  | long |
| f5_bigip.log.request.method |  | keyword |
| f5_bigip.log.request.min_duration |  | long |
| f5_bigip.log.request.path |  | keyword |
| f5_bigip.log.request.protocol |  | keyword |
| f5_bigip.log.request.status |  | keyword |
| f5_bigip.log.request.user_agent |  | keyword |
| f5_bigip.log.request.x_forwarded_for |  | keyword |
| f5_bigip.log.request_date_time |  | date |
| f5_bigip.log.request_status |  | keyword |
| f5_bigip.log.res.start_time |  | date |
| f5_bigip.log.resp |  | keyword |
| f5_bigip.log.response.code |  | long |
| f5_bigip.log.response.duration |  | long |
| f5_bigip.log.response.duration_hit_count |  | long |
| f5_bigip.log.response.max_duration |  | long |
| f5_bigip.log.response.min_duration |  | long |
| f5_bigip.log.response.value |  | keyword |
| f5_bigip.log.route_domain |  | keyword |
| f5_bigip.log.rxbad_cookie |  | long |
| f5_bigip.log.rxbadseg |  | long |
| f5_bigip.log.rxbadsum |  | long |
| f5_bigip.log.rxcookie |  | long |
| f5_bigip.log.rxooseg |  | long |
| f5_bigip.log.rxrst |  | long |
| f5_bigip.log.sa_translation.pool |  | keyword |
| f5_bigip.log.sa_translation.type |  | keyword |
| f5_bigip.log.send_to_vs |  | keyword |
| f5_bigip.log.server.hit_count |  | long |
| f5_bigip.log.server.ip |  | ip |
| f5_bigip.log.server.latency.max |  | long |
| f5_bigip.log.server.latency.min |  | long |
| f5_bigip.log.server.latency.total |  | long |
| f5_bigip.log.server_side.network.latency |  | long |
| f5_bigip.log.server_side.network.max_latency |  | long |
| f5_bigip.log.server_side.network.min_latency |  | long |
| f5_bigip.log.session.id |  | keyword |
| f5_bigip.log.severity.code |  | long |
| f5_bigip.log.severity.name |  | keyword |
| f5_bigip.log.sig.cves |  | keyword |
| f5_bigip.log.sig.ids |  | keyword |
| f5_bigip.log.sig.names |  | keyword |
| f5_bigip.log.sig.set_names |  | keyword |
| f5_bigip.log.slot.id |  | keyword |
| f5_bigip.log.slot.number |  | long |
| f5_bigip.log.sndpack |  | long |
| f5_bigip.log.software_drops |  | long |
| f5_bigip.log.sos.application_response_time |  | long |
| f5_bigip.log.sos.client_side_network_latency |  | long |
| f5_bigip.log.sos.client_ttfb |  | long |
| f5_bigip.log.sos.request_duration |  | long |
| f5_bigip.log.sos.response_duration |  | long |
| f5_bigip.log.sos.server_side_network_latency |  | long |
| f5_bigip.log.source.fqdn |  | keyword |
| f5_bigip.log.source.ip |  | ip |
| f5_bigip.log.source.ip_route_domain |  | keyword |
| f5_bigip.log.source.ipint_categories |  | keyword |
| f5_bigip.log.source.port |  | long |
| f5_bigip.log.source.user |  | keyword |
| f5_bigip.log.source.user_group |  | keyword |
| f5_bigip.log.src.geo |  | keyword |
| f5_bigip.log.src.ip |  | ip |
| f5_bigip.log.src.port |  | long |
| f5_bigip.log.src.zone |  | keyword |
| f5_bigip.log.staged.sig.cves |  | keyword |
| f5_bigip.log.staged.sig.ids |  | keyword |
| f5_bigip.log.staged.sig.names |  | keyword |
| f5_bigip.log.staged.sig.set_names |  | keyword |
| f5_bigip.log.staged.threat_campaign_names |  | keyword |
| f5_bigip.log.stat_src |  | keyword |
| f5_bigip.log.state |  | keyword |
| f5_bigip.log.sub_violations |  | keyword |
| f5_bigip.log.subnet.ip |  | ip |
| f5_bigip.log.subnet.name |  | keyword |
| f5_bigip.log.subnet.route_domain |  | keyword |
| f5_bigip.log.support.id |  | keyword |
| f5_bigip.log.swap |  | long |
| f5_bigip.log.sync_color |  | keyword |
| f5_bigip.log.sync_mode |  | keyword |
| f5_bigip.log.sync_status |  | keyword |
| f5_bigip.log.sync_summary |  | keyword |
| f5_bigip.log.syncacheover |  | long |
| f5_bigip.log.system.hostname |  | keyword |
| f5_bigip.log.system.ihealth_link |  | keyword |
| f5_bigip.log.system.qkview_number |  | keyword |
| f5_bigip.log.system_timestamp |  | date |
| f5_bigip.log.tap.event_id |  | keyword |
| f5_bigip.log.tap.requested_actions |  | keyword |
| f5_bigip.log.tap.sent_token |  | long |
| f5_bigip.log.tap.transaction_id |  | keyword |
| f5_bigip.log.tap.vid |  | keyword |
| f5_bigip.log.tcp_prof |  | keyword |
| f5_bigip.log.telemetry.event.category |  | keyword |
| f5_bigip.log.telemetry.timestamp |  | date |
| f5_bigip.log.telemetry_service_info.cycle_end |  | date |
| f5_bigip.log.telemetry_service_info.cycle_start |  | date |
| f5_bigip.log.telemetry_service_info.polling_interval |  | long |
| f5_bigip.log.tenant |  | keyword |
| f5_bigip.log.threat_campaign_names |  | keyword |
| f5_bigip.log.throughput.avg |  | long |
| f5_bigip.log.throughput.health |  | long |
| f5_bigip.log.throughput.req_per_interval.total |  | long |
| f5_bigip.log.throughput.req_per_sec.max |  | long |
| f5_bigip.log.throughput.resp_per_interval.total |  | long |
| f5_bigip.log.throughput.resp_per_sec.max |  | long |
| f5_bigip.log.throughput_performance.\*.average |  | object |
| f5_bigip.log.throughput_performance.\*.current |  | object |
| f5_bigip.log.throughput_performance.\*.max |  | object |
| f5_bigip.log.timestamp |  | date |
| f5_bigip.log.tmm_cpu |  | long |
| f5_bigip.log.tmm_memory |  | long |
| f5_bigip.log.tmm_traffic.client_side_traffic.bits_in |  | long |
| f5_bigip.log.tmm_traffic.client_side_traffic.bits_out |  | long |
| f5_bigip.log.tmm_traffic.server_side_traffic.bits_in |  | long |
| f5_bigip.log.tmm_traffic.server_side_traffic.bits_out |  | long |
| f5_bigip.log.tps.max |  | double |
| f5_bigip.log.transaction_outcome |  | keyword |
| f5_bigip.log.translated.dest.ip |  | ip |
| f5_bigip.log.translated.dest.port |  | long |
| f5_bigip.log.translated.ip_protocol |  | keyword |
| f5_bigip.log.translated.route_domain |  | keyword |
| f5_bigip.log.translated.source.ip |  | ip |
| f5_bigip.log.translated.source.port |  | long |
| f5_bigip.log.translated.vlan |  | keyword |
| f5_bigip.log.txrexmits |  | long |
| f5_bigip.log.unit_host |  | keyword |
| f5_bigip.log.unit_hostname |  | keyword |
| f5_bigip.log.uri |  | keyword |
| f5_bigip.log.url |  | keyword |
| f5_bigip.log.user.agent |  | keyword |
| f5_bigip.log.user.name |  | keyword |
| f5_bigip.log.user.sessions.new_total |  | long |
| f5_bigip.log.username |  | keyword |
| f5_bigip.log.version |  | keyword |
| f5_bigip.log.version_build |  | keyword |
| f5_bigip.log.violate_details |  | keyword |
| f5_bigip.log.violation.details |  | keyword |
| f5_bigip.log.violation.rating |  | long |
| f5_bigip.log.violations |  | keyword |
| f5_bigip.log.vip |  | keyword |
| f5_bigip.log.virtual.ip |  | ip |
| f5_bigip.log.virtual.name |  | keyword |
| f5_bigip.log.virtual.server |  | keyword |
| f5_bigip.log.virtual_server_name |  | keyword |
| f5_bigip.log.virus_name |  | keyword |
| f5_bigip.log.vlan |  | keyword |
| f5_bigip.log.vs_name |  | keyword |
| f5_bigip.log.web_application_name |  | keyword |
| f5_bigip.log.websocket.direction |  | keyword |
| f5_bigip.log.websocket.message_type |  | keyword |
| f5_bigip.log.wl_events |  | long |
| f5_bigip.log.x_forwarded_for_header_value |  | ip |
| host.containerized | If the host is a container. | boolean |
| host.os.build | OS build information. | keyword |
| host.os.codename | OS codename, if any. | keyword |
| input.type | Input type | keyword |
| log.file.device_id | ID of the device containing the filesystem where the file resides. | keyword |
| log.file.fingerprint | The sha256 fingerprint identity of the file when fingerprinting is enabled. | keyword |
| log.file.idxhi | The high-order part of a unique identifier that is associated with a file. (Windows-only) | keyword |
| log.file.idxlo | The low-order part of a unique identifier that is associated with a file. (Windows-only) | keyword |
| log.file.inode | Inode number of the log file. | keyword |
| log.file.vol | The serial number of the volume that contains a file. (Windows-only) | keyword |
| log.offset | Log offset | long |


### syslog

This is the `syslog` dataset.

#### Example

An example event for `syslog` looks as following:

```json
{
    "@timestamp": "2012-02-24T08:47:40.000Z",
    "agent": {
        "ephemeral_id": "68535a4e-9da4-4fa5-9185-a1b862e8b58b",
        "id": "3b56a4ef-6350-4b1e-8215-21bdbd84446f",
        "name": "elastic-agent-93692",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "f5_bigip.syslog",
        "namespace": "58703",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "3b56a4ef-6350-4b1e-8215-21bdbd84446f",
        "snapshot": false,
        "version": "9.4.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "web",
            "network"
        ],
        "dataset": "f5_bigip.syslog",
        "ingested": "2026-12-20T13:34:15Z",
        "kind": "event",
        "module": "f5_bigip",
        "original": "81.2.69.144 - - [24/Feb/2012:03:47:40 -0500] \"GET / HTTP/1.1\" 200 222",
        "outcome": "success",
        "provider": "ncsa",
        "timezone": "Local",
        "type": [
            "access",
            "connection"
        ]
    },
    "http": {
        "request": {
            "method": "GET"
        },
        "response": {
            "status_code": 200
        },
        "version": "1.1"
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "192.168.249.3:43760"
        }
    },
    "observer": {
        "product": "BIG-IP",
        "vendor": "F5"
    },
    "related": {
        "ip": [
            "81.2.69.144"
        ]
    },
    "source": {
        "address": "81.2.69.144",
        "bytes": 222,
        "geo": {
            "city_name": "London",
            "continent_name": "Europe",
            "country_iso_code": "GB",
            "country_name": "United Kingdom",
            "location": {
                "coordinates": [
                    -0.0931,
                    51.5142
                ],
                "type": "Point"
            },
            "region_iso_code": "GB-ENG",
            "region_name": "England"
        },
        "ip": "81.2.69.144"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "f5_bigip-syslog"
    ],
    "url": {
        "original": "/",
        "path": "/"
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
| destination.address | Some event destination addresses are defined ambiguously. The event will sometimes list an IP, a domain or a unix socket.  You should always store the raw address in the `.address` field. Then it should be duplicated to `.ip` or `.domain`, depending on which one it is. | keyword |
| destination.as.number | Unique number allocated to the autonomous system. The autonomous system number (ASN) uniquely identifies each network on the Internet. | long |
| destination.as.organization.name | Organization name. | keyword |
| destination.as.organization.name.text | Multi-field of `destination.as.organization.name`. | match_only_text |
| destination.bytes | Bytes sent from the destination to the source. | long |
| destination.geo.city_name | City name. | keyword |
| destination.geo.continent_name | Name of the continent. | keyword |
| destination.geo.country_iso_code | Country ISO code. | keyword |
| destination.geo.country_name | Country name. | keyword |
| destination.geo.location | Longitude and latitude. | geo_point |
| destination.geo.region_iso_code | Region ISO code. | keyword |
| destination.geo.region_name | Region name. | keyword |
| destination.ip | IP address of the destination (IPv4 or IPv6). | ip |
| destination.nat.ip | Translated ip of destination based NAT sessions (e.g. internet to private DMZ) Typically used with load balancers, firewalls, or routers. | ip |
| destination.nat.port | Port the source session is translated to by NAT Device. Typically used with load balancers, firewalls, or routers. | long |
| destination.port | Port of the destination. | long |
| dns.question.class | The class of records being queried. | keyword |
| dns.question.name | The name being queried. If the name field contains non-printable characters (below 32 or above 126), those characters should be represented as escaped base 10 integers (\DDD). Back slashes and quotes should be escaped. Tabs, carriage returns, and line feeds should be converted to \t, \r, and \n respectively. | keyword |
| dns.question.type | The type of record being queried. | keyword |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.code | Identification code for this event, if one exists. Some event sources use event codes to identify messages unambiguously, regardless of message language or wording adjustments over time. An example of this is the Windows Event ID. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.duration | Duration of the event in nanoseconds. If `event.start` and `event.end` are known this value should be the difference between the end and start time. | long |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.id | Unique ID to describe the event. | keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.timezone | This field should be populated when the event's timestamp does not include timezone information already (e.g. default Syslog timestamps). It's optional otherwise. Acceptable timezone formats are: a canonical ID (e.g. "Europe/Amsterdam"), abbreviated (e.g. "EST") or an HH:mm differential (e.g. "-05:00"). | keyword |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| f5_bigip.syslog.access.profile | APM access profile path. | keyword |
| f5_bigip.syslog.acl_policy_type | AFM ACL policy type. | keyword |
| f5_bigip.syslog.acl_rule_uuid | AFM ACL rule UUID. | keyword |
| f5_bigip.syslog.actual_mitigation_action | Bot Defense actual mitigation action. | keyword |
| f5_bigip.syslog.actual_mitigation_action_reason | Reason for the actual Bot Defense mitigation action. | keyword |
| f5_bigip.syslog.additional_bot_signatures | Additional Bot Defense signatures. | keyword |
| f5_bigip.syslog.anomalies | Bot Defense anomaly names. | keyword |
| f5_bigip.syslog.anomaly_attack_type | ASM anomaly attack type. | keyword |
| f5_bigip.syslog.anomaly_categories | Bot Defense anomaly categories. | keyword |
| f5_bigip.syslog.answer | DNS answer from GTM or iRule logs. | keyword |
| f5_bigip.syslog.application_display_name | Bot Defense application display name. | keyword |
| f5_bigip.syslog.application_version | Bot Defense application version. | keyword |
| f5_bigip.syslog.attack.type | ASM or AFM attack type. | keyword |
| f5_bigip.syslog.attack_id | ASM anomaly attack identifier. | keyword |
| f5_bigip.syslog.attack_status | ASM anomaly attack status. | keyword |
| f5_bigip.syslog.attack_type | Vendor attack type string. | keyword |
| f5_bigip.syslog.attempts | Authentication attempt count from audit logs. | keyword |
| f5_bigip.syslog.bot.name | Detected bot name. | keyword |
| f5_bigip.syslog.bot.signature | Bot signature. | keyword |
| f5_bigip.syslog.bot.signature_category | Bot signature category. | keyword |
| f5_bigip.syslog.bot_name | Detected bot name. | keyword |
| f5_bigip.syslog.bot_signature | Bot signature. | keyword |
| f5_bigip.syslog.bot_signature_category | Bot signature category. | keyword |
| f5_bigip.syslog.browser_actual_verification_action | Bot Defense browser verification action taken. | keyword |
| f5_bigip.syslog.browser_actual_verification_action_reason | Reason for the browser verification action. | keyword |
| f5_bigip.syslog.browser_configured_verification_action | Configured Bot Defense browser verification action. | keyword |
| f5_bigip.syslog.browser_verification_status | Bot Defense browser verification status. | keyword |
| f5_bigip.syslog.captcha_status | CAPTCHA challenge status. | keyword |
| f5_bigip.syslog.class | Bot Defense classification. | keyword |
| f5_bigip.syslog.classification_reason | Bot Defense classification reason. | keyword |
| f5_bigip.syslog.client.hostname | APM client hostname. | keyword |
| f5_bigip.syslog.client_ip_geo_location | Vendor client geo location label. | keyword |
| f5_bigip.syslog.client_type | Bot Defense client type. | keyword |
| f5_bigip.syslog.cmd_data | Audit command text. | keyword |
| f5_bigip.syslog.configuration_date_time | Bot or DoS configuration timestamp as sent by the device. | keyword |
| f5_bigip.syslog.configured_mitigation_action | Configured Bot Defense mitigation action. | keyword |
| f5_bigip.syslog.configured_mitigation_action_reason | Reason for the configured mitigation action. | keyword |
| f5_bigip.syslog.context_name | Virtual server or context name. | keyword |
| f5_bigip.syslog.context_type | AFM or Bot context type. | keyword |
| f5_bigip.syslog.cookie | HTTP cookie from iRule request logging. | keyword |
| f5_bigip.syslog.current_mitigation | ASM current mitigation mode. | keyword |
| f5_bigip.syslog.data_center | GTM data center path from iRule DNS logs. | keyword |
| f5_bigip.syslog.detection_mode | ASM anomaly detection mode. | keyword |
| f5_bigip.syslog.device_blade | DoS device blade identifier. | keyword |
| f5_bigip.syslog.device_id | Bot or DoS device identifier. | keyword |
| f5_bigip.syslog.device_id_action | Bot Defense device ID action. | keyword |
| f5_bigip.syslog.device_id_status | Bot Defense device ID status. | keyword |
| f5_bigip.syslog.device_product | F5 module name from the log payload. | keyword |
| f5_bigip.syslog.device_version | BIG-IP software version from the log payload. | keyword |
| f5_bigip.syslog.dns_len | DNS message length from iRule DNS logs. | keyword |
| f5_bigip.syslog.dns_server_ip | DNS server IP from iRule DNS logs. | keyword |
| f5_bigip.syslog.dos.attack_name | DoS attack name. | keyword |
| f5_bigip.syslog.dos_attack_detection_mode | DoS attack detection mode. | keyword |
| f5_bigip.syslog.dos_attack_event | DoS attack event. | keyword |
| f5_bigip.syslog.dos_attack_id | DoS attack identifier. | keyword |
| f5_bigip.syslog.dos_attack_latency | DoS attack latency. | keyword |
| f5_bigip.syslog.dos_attack_name | DoS attack name. | keyword |
| f5_bigip.syslog.dos_attack_tps | DoS attack transactions per second. | keyword |
| f5_bigip.syslog.dos_baseline_latency | DoS baseline latency. | keyword |
| f5_bigip.syslog.dos_baseline_tps | DoS baseline transactions per second. | keyword |
| f5_bigip.syslog.dos_baseline_traffic_percent | DoS baseline traffic percent. | keyword |
| f5_bigip.syslog.dos_current_traffic_percent | DoS current traffic percent. | keyword |
| f5_bigip.syslog.dos_detection_condition | DoS detection condition. | keyword |
| f5_bigip.syslog.dos_detection_threshold | DoS detection threshold. | keyword |
| f5_bigip.syslog.dos_dropped_requests_count | Count of requests dropped by DoS mitigation. | keyword |
| f5_bigip.syslog.dos_incoming_requests_count | Count of incoming requests during a DoS event. | keyword |
| f5_bigip.syslog.dos_mitigate_to_threshold | DoS mitigate-to threshold. | keyword |
| f5_bigip.syslog.dos_mitigation_action | DoS mitigation action. | keyword |
| f5_bigip.syslog.dos_mitigation_reason | DoS mitigation reason. | keyword |
| f5_bigip.syslog.drop_reason | AFM drop reason. | keyword |
| f5_bigip.syslog.errdefs_msg_name | F5 errdefs message name. | keyword |
| f5_bigip.syslog.event_id | DoS event identifier. | keyword |
| f5_bigip.syslog.event_name | AFM NAT event name. | keyword |
| f5_bigip.syslog.f5_asm | ASM product identifier from vendor logs. | keyword |
| f5_bigip.syslog.flow_id | AFM connection flow identifier. | keyword |
| f5_bigip.syslog.folder | tmsh working folder from audit logs. | keyword |
| f5_bigip.syslog.geo_location | Vendor geo location label. | keyword |
| f5_bigip.syslog.gtm_server | GTM server path from iRule DNS logs. | keyword |
| f5_bigip.syslog.http_class | ASM HTTP class name (short alias of http_class_name). | keyword |
| f5_bigip.syslog.http_class_name | ASM HTTP class name. | keyword |
| f5_bigip.syslog.http_content_type | HTTP content type from iRule request logging. | keyword |
| f5_bigip.syslog.http_protocol_indication | HTTP or HTTPS protocol indication from Bot Defense logs. | keyword |
| f5_bigip.syslog.human_behaviour | Bot Defense human behaviour label. | keyword |
| f5_bigip.syslog.imei | Device IMEI from Bot Defense. | keyword |
| f5_bigip.syslog.ip_address_intelligence | ASM IP intelligence categories. | keyword |
| f5_bigip.syslog.ip_intelligence.threat_name | AFM IP intelligence threat categories. | keyword |
| f5_bigip.syslog.ip_intelligence_policy_name | AFM IP intelligence policy name. | keyword |
| f5_bigip.syslog.ip_intelligence_threat_name | AFM IP intelligence threat categories. | keyword |
| f5_bigip.syslog.ip_route_domain | IP with route domain from ASM or AFM logs. | keyword |
| f5_bigip.syslog.ip_with_route_domain | Client IP with route domain suffix. | keyword |
| f5_bigip.syslog.is_trunct | ASM truncated-request flag. | keyword |
| f5_bigip.syslog.is_wideip | Whether the DNS name is a GTM wide IP. | keyword |
| f5_bigip.syslog.jailbroken_or_rooted_device | Bot Defense jailbroken or rooted device flag. | keyword |
| f5_bigip.syslog.login_stress | ASM brute-force login stress value. | keyword |
| f5_bigip.syslog.micro_service_matched_wildcard_url | Bot Defense micro-service matched wildcard URL. | keyword |
| f5_bigip.syslog.micro_service_name | Bot Defense micro-service name. | keyword |
| f5_bigip.syslog.micro_service_type | Bot Defense micro-service type. | keyword |
| f5_bigip.syslog.mitigated_entity_failed_logins | Failed logins for the mitigated entity. | keyword |
| f5_bigip.syslog.mitigated_entity_failed_logins_threshold | Failed logins threshold for the mitigated entity. | keyword |
| f5_bigip.syslog.mitigated_entity_name | ASM mitigated entity name. | keyword |
| f5_bigip.syslog.mitigated_entity_value | ASM mitigated entity value. | keyword |
| f5_bigip.syslog.mitigated_ipaddr_geo | Geo label for the mitigated IP. | keyword |
| f5_bigip.syslog.mobile_in_emulation_mode | Bot Defense mobile emulation flag. | keyword |
| f5_bigip.syslog.module | tmsh module prompt from audit logs. | keyword |
| f5_bigip.syslog.operation_mode | ASM policy operation mode. | keyword |
| f5_bigip.syslog.os_name | Bot Defense client OS name. | keyword |
| f5_bigip.syslog.partition | BIG-IP partition name. | keyword |
| f5_bigip.syslog.partition_name | BIG-IP partition name from AFM or DoS logs. | keyword |
| f5_bigip.syslog.policy_apply_date | ASM policy apply timestamp as sent by the device. | keyword |
| f5_bigip.syslog.pool.name | LTM pool name. | keyword |
| f5_bigip.syslog.previous_action | Previous Bot Defense action. | keyword |
| f5_bigip.syslog.previous_initiated_action | Previous initiated Bot Defense action. | keyword |
| f5_bigip.syslog.previous_initiated_action_status | Status of the previous initiated action. | keyword |
| f5_bigip.syslog.previous_request_date_time | Previous request timestamp as sent by the device. | keyword |
| f5_bigip.syslog.previous_support_id | Previous Bot Defense support ID. | keyword |
| f5_bigip.syslog.profile_name | Bot or DoS profile name. | keyword |
| f5_bigip.syslog.reported_entity_type | DoS reported entity type. | keyword |
| f5_bigip.syslog.reputation | APM IP reputation label. | keyword |
| f5_bigip.syslog.req_elapsed_time | iRule request elapsed time. | keyword |
| f5_bigip.syslog.req_start_time | iRule request start time as sent by the device. | keyword |
| f5_bigip.syslog.request | Full HTTP request dump. | keyword |
| f5_bigip.syslog.res_start_time | iRule response start time as sent by the device. | keyword |
| f5_bigip.syslog.response | ASM response body or logging status. | keyword |
| f5_bigip.syslog.route_domain | Route domain identifier. | keyword |
| f5_bigip.syslog.sa_translation_pool | AFM source address translation pool. | keyword |
| f5_bigip.syslog.sa_translation_type | AFM source address translation type. | keyword |
| f5_bigip.syslog.session.id | APM, ASM, or Bot session identifier. | keyword |
| f5_bigip.syslog.severity | Vendor severity string or number from the payload. | keyword |
| f5_bigip.syslog.sig_ids | ASM attack signature identifiers. | keyword |
| f5_bigip.syslog.sig_names | ASM attack signature names. | keyword |
| f5_bigip.syslog.signature.id | ASM attack signature identifiers. | keyword |
| f5_bigip.syslog.signature.name | ASM attack signature names. | keyword |
| f5_bigip.syslog.slot | vCMP or chassis slot from the syslog hostname. | keyword |
| f5_bigip.syslog.software_version | ASM software version. | keyword |
| f5_bigip.syslog.src_geo_info | Source geo label from iRule DNS logs. | keyword |
| f5_bigip.syslog.sub_violates | ASM sub-violations (short alias of sub_violations). | keyword |
| f5_bigip.syslog.sub_violations | ASM sub-violations. | keyword |
| f5_bigip.syslog.translated_ip_protocol | Translated IP protocol. | keyword |
| f5_bigip.syslog.translated_route_domain | Translated route domain. | keyword |
| f5_bigip.syslog.translated_vlan | Translated VLAN path. | keyword |
| f5_bigip.syslog.tty | Audit tty or login path. | keyword |
| f5_bigip.syslog.unused | Unused CSV placeholder. | keyword |
| f5_bigip.syslog.unused1 | Unused CSV placeholder. | keyword |
| f5_bigip.syslog.unused2 | Unused CSV placeholder. | keyword |
| f5_bigip.syslog.unused3 | Unused CSV placeholder. | keyword |
| f5_bigip.syslog.uri_path | URI path from RFC5424 JSON iRule logs. | keyword |
| f5_bigip.syslog.violate_rate | ASM or DoS violation rate. | keyword |
| f5_bigip.syslog.violations | ASM violations. | keyword |
| f5_bigip.syslog.virtual_ip | Virtual server IP from iRule request logging. | keyword |
| f5_bigip.syslog.virtual_server | Virtual server name or path. | keyword |
| f5_bigip.syslog.virus_name | ASM virus name. | keyword |
| f5_bigip.syslog.vlan | VLAN path. | keyword |
| f5_bigip.syslog.wideip | GTM wide IP path from iRule DNS logs. | keyword |
| f5_bigip.syslog.x_forwarded_for | X-Forwarded-For header value. | keyword |
| f5_bigip.syslog.x_forwarded_for_header_value | X-Forwarded-For header value from ASM logs. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| http.request.method | HTTP request method. The value should retain its casing from the original event. For example, `GET`, `get`, and `GeT` are all considered valid values for this field. | keyword |
| http.request.referrer | Referrer for this HTTP request. | keyword |
| http.response.status_code | HTTP response status code. | long |
| http.version | HTTP version. | keyword |
| input.type | Type of filebeat input. | keyword |
| log.file.device_id | Device ID of the file. | keyword |
| log.file.fingerprint | The sha256 fingerprint identity of the file when fingerprinting is enabled. | keyword |
| log.file.idxhi | Windows file identity high index. | keyword |
| log.file.idxlo | Windows file identity low index. | keyword |
| log.file.inode | Inode number of the file. | keyword |
| log.file.path | Path to the log file. | keyword |
| log.file.vol | Windows file identity volume. | keyword |
| log.level | Original log level of the log event. If the source of the event provides a log level or textual severity, this is the one that goes in `log.level`. If your source doesn't specify one, you may put your event transport's severity here (e.g. Syslog severity). Some examples are `warn`, `err`, `i`, `informational`. | keyword |
| log.offset | Log offset. | long |
| log.source.address | Source address from which the syslog message was received. | keyword |
| log.syslog.facility.code | The Syslog numeric facility of the log event, if available. According to RFCs 5424 and 3164, this value should be an integer between 0 and 23. | long |
| log.syslog.facility.name | The Syslog text-based facility of the log event, if available. | keyword |
| log.syslog.priority | Syslog numeric priority of the event, if available. According to RFCs 5424 and 3164, the priority is 8 \* facility + severity. This number is therefore expected to contain a value between 0 and 191. | long |
| log.syslog.severity.code | The Syslog numeric severity of the log event, if available. If the event source publishing via Syslog provides a different numeric severity value (e.g. firewall, IDS), your source's numeric severity should go to `event.severity`. If the event source does not specify a distinct severity, you can optionally copy the Syslog severity to `event.severity`. | long |
| log.syslog.severity.name | The Syslog numeric severity of the log event, if available. If the event source publishing via Syslog provides a different severity value (e.g. firewall, IDS), your source's text severity should go to `log.level`. If the event source does not specify a distinct severity, you can optionally copy the Syslog severity to `log.level`. | keyword |
| message | For log events the message field contains the log message, optimized for viewing in a log viewer. For structured logs without an original message field, other fields can be concatenated to form a human-readable summary of the event. If multiple messages exist, they can be combined into one message. | match_only_text |
| network.community_id | A hash of source and destination IPs and ports, as well as the protocol used in a communication. This is a tool-agnostic standard to identify flows. Learn more at https://github.com/corelight/community-id-spec. | keyword |
| network.protocol | In the OSI Model this would be the Application Layer protocol. For example, `http`, `dns`, or `ssh`. The field value must be normalized to lowercase for querying. | keyword |
| network.transport | Same as network.iana_number, but instead using the Keyword name of the transport layer (udp, tcp, ipv6-icmp, etc.) The field value must be normalized to lowercase for querying. | keyword |
| observer.hostname | Hostname of the observer. | keyword |
| observer.ip | IP addresses of the observer. | ip |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| process.name | Process name. Sometimes called program name or similar. | keyword |
| process.name.text | Multi-field of `process.name`. | match_only_text |
| process.pid | Process id. | long |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| rule.id | A rule ID that is unique within the scope of an agent, observer, or other entity using the rule for detection of this event. | keyword |
| rule.name | The name of the rule or signature generating the event. | keyword |
| source.address | Some event source addresses are defined ambiguously. The event will sometimes list an IP, a domain or a unix socket.  You should always store the raw address in the `.address` field. Then it should be duplicated to `.ip` or `.domain`, depending on which one it is. | keyword |
| source.as.number | Unique number allocated to the autonomous system. The autonomous system number (ASN) uniquely identifies each network on the Internet. | long |
| source.as.organization.name | Organization name. | keyword |
| source.as.organization.name.text | Multi-field of `source.as.organization.name`. | match_only_text |
| source.bytes | Bytes sent from the source to the destination. | long |
| source.geo.city_name | City name. | keyword |
| source.geo.continent_name | Name of the continent. | keyword |
| source.geo.country_iso_code | Country ISO code. | keyword |
| source.geo.country_name | Country name. | keyword |
| source.geo.location | Longitude and latitude. | geo_point |
| source.geo.region_iso_code | Region ISO code. | keyword |
| source.geo.region_name | Region name. | keyword |
| source.ip | IP address of the source (IPv4 or IPv6). | ip |
| source.nat.ip | Translated ip of source based NAT sessions (e.g. internal client to internet) Typically connections traversing load balancers, firewalls, or routers. | ip |
| source.nat.port | Translated port of source based NAT sessions. (e.g. internal client to internet) Typically used with load balancers, firewalls, or routers. | long |
| source.port | Port of the source. | long |
| tags | List of keywords used to tag each event. | keyword |
| tls.cipher | String indicating the cipher used during the current connection. | keyword |
| tls.version | Numeric part of the version parsed from the original string. | keyword |
| url.domain | Domain of the url, such as "www.elastic.co". In some cases a URL may refer to an IP and/or port directly, without a domain name. In this case, the IP address would go to the `domain` field. If the URL contains a literal IPv6 address enclosed by `[` and `]` (IETF RFC 2732), the `[` and `]` characters should also be captured in the `domain` field. | keyword |
| url.original | Unmodified original url as seen in the event source. Note that in network monitoring, the observed URL may be a full URL, whereas in access logs, the URL is often just represented as a path. This field is meant to represent the URL as it was observed, complete or not. | wildcard |
| url.original.text | Multi-field of `url.original`. | match_only_text |
| url.path | Path of the request, such as "/search". | wildcard |
| url.port | Port of the request, such as 443. | long |
| url.query | The query field describes the query string of the request, such as "q=elasticsearch". The `?` is excluded from the query string. If a URL contains no `?`, there is no query field. If there is a `?` but no query, the query field exists with an empty string. The `exists` query can be used to differentiate between the two cases. | keyword |
| url.scheme | Scheme of the request, such as "https". Note: The `:` is not part of the scheme. | keyword |
| user.name | Short name or login of the user. | keyword |
| user.name.text | Multi-field of `user.name`. | match_only_text |
| user.roles | Array of user roles at the time of the event. | keyword |
| user_agent.device.name | Name of the device. | keyword |
| user_agent.name | Name of the user agent. | keyword |
| user_agent.original | Unparsed user_agent string. | keyword |
| user_agent.original.text | Multi-field of `user_agent.original`. | match_only_text |
| user_agent.os.full | Operating system name, including the version or code name. | keyword |
| user_agent.os.full.text | Multi-field of `user_agent.os.full`. | match_only_text |
| user_agent.os.name | Operating system name, without the version. | keyword |
| user_agent.os.name.text | Multi-field of `user_agent.os.name`. | match_only_text |
| user_agent.os.version | Operating system version as a raw string. | keyword |
| user_agent.version | Version of the user agent. | keyword |

