# KnowBe4 Defend Integration

The KnowBe4 Defend integration collects **email threat events** from KnowBe4 Defend (formerly Egress Defend): suspicious and dangerous inbound emails, clicks on their links, replies and forwards, and emails reported as phishing. It uses the [Defend API](https://support.knowbe4.com/hc/en-us/articles/54191479049235-Defend-API-Guide). It is about inbound email protection; phishing simulations and security awareness training are other KnowBe4 products.

## What you can do with it

- Alert when a user clicks a link in a dangerous email.
- Correlate a phishing email with endpoint and sign-in activity of its recipients.
- Follow the emails that users report as phishing.

## Data streams

- **`email_event`**: Email threat events: `EmailReceived`, `EmailLinkClicked`, `EmailResponse` and `PhishReported`.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Ask KnowBe4 support for a Defend API key. A global administrator of the Defend console should own it.
2. Choose the API URL of your region.
3. Fill in the primary domain of your organization and the API key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **KnowBe4 Defend** and select it.
3. Click **Add KnowBe4 Defend**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- The Defend API allows 200 calls per hour and per IP address. Keep an interval of 10 minutes or more.
- A `400` error usually means that the primary domain is wrong.
- KnowBe4 removes the subject, links and attachments 40 days after an email was received: a long initial interval returns events without them.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Email events

Email threat events: `EmailReceived`, `EmailLinkClicked`, `EmailResponse` and `PhishReported`.

An example event for `email_event` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.120Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "knowbe4_defend.email_event",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "snapshot": false,
        "version": "9.4.0"
    },
    "email": {
        "attachments": [
            {
                "file": {
                    "name": "invoice.html"
                }
            }
        ],
        "delivery_timestamp": "2026-12-01T10:00:00.000Z",
        "from": {
            "address": [
                "invoice@billing.example.net"
            ]
        },
        "message_id": "a1@billing.example.net",
        "reply_to": {
            "address": [
                "pay@example.org"
            ]
        },
        "sender": {
            "address": "bounce@billing.example.net"
        },
        "subject": "Overdue invoice",
        "to": {
            "address": [
                "jane@example.com"
            ]
        }
    },
    "event": {
        "action": "EmailReceived",
        "category": [
            "email"
        ],
        "dataset": "knowbe4_defend.email_event",
        "kind": "event",
        "module": "knowbe4_defend",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "knowbe4_defend": {
        "email_event": {
            "email": {
                "attachments": [
                    {
                        "name": "invoice.html",
                        "size": 18234
                    }
                ],
                "auth": {
                    "dkim": "none",
                    "dmarc": "fail",
                    "raw_auth": "spf=fail smtp.mailfrom=billing.example.net; dkim=none; dmarc=fail",
                    "spf": "fail"
                },
                "first_time_sender": true,
                "from": [
                    {
                        "display_name": "Accounts Team",
                        "domain": "billing.example.net",
                        "local_part": "invoice"
                    }
                ],
                "from_address_domain_created_date": "2026-11-28T00:00:00Z",
                "links": [
                    {
                        "clicks": 1,
                        "domain": "login.example.org",
                        "in_attachment": false,
                        "occurrences": 2
                    }
                ],
                "links_clicked": 0,
                "ms_scl": 5,
                "payload_type": "links",
                "phish_type": [
                    "credentialHarvesting"
                ],
                "primary_domain": "example.com",
                "received_at": "2026-12-01T10:00:00Z",
                "reply_to": "pay@example.org",
                "threat": "dangerous",
                "to": [
                    {
                        "display_name": "Jane",
                        "domain": "example.com",
                        "local_part": "jane"
                    }
                ],
                "trust": "firstTimeSender"
            },
            "time": "2026-12-01T10:00:00.120Z"
        }
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane@example.com"
        ]
    },
    "source": {
        "as": {
            "number": 64502,
            "organization": {
                "name": "Documentation ASN"
            }
        },
        "geo": {
            "city_name": "Madrid",
            "continent_name": "Europe",
            "country_iso_code": "ES",
            "country_name": "Spain",
            "location": {
                "lat": 40.41639,
                "lon": -3.7025
            },
            "region_iso_code": "ES-M",
            "region_name": "Madrid"
        },
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "knowbe4_defend-email_event"
    ]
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
| knowbe4_defend.email_event.email.attachments | Attachments of the email, with their size in bytes. | flattened |
| knowbe4_defend.email_event.email.auth | SPF, DKIM and DMARC results. | flattened |
| knowbe4_defend.email_event.email.first_time_sender | Whether the sender writes to the organization for the first time. | boolean |
| knowbe4_defend.email_event.email.from | Senders in the From header. | flattened |
| knowbe4_defend.email_event.email.from_address_domain_created_date | Creation date of the domain of the sender. | date |
| knowbe4_defend.email_event.email.links | Links of the email, with their number of clicks. | flattened |
| knowbe4_defend.email_event.email.links_clicked | Number of clicks on the links of the email. | long |
| knowbe4_defend.email_event.email.ms_scl | Microsoft spam confidence level, from -1 to 10. | long |
| knowbe4_defend.email_event.email.payload_type | Type of payload: socialEngineering, attachment, links or finance. | keyword |
| knowbe4_defend.email_event.email.phish_type | Types of phishing, only for dangerous emails. | keyword |
| knowbe4_defend.email_event.email.primary_domain | Primary domain as reported by KnowBe4 Defend. | keyword |
| knowbe4_defend.email_event.email.received_at | Received at as reported by KnowBe4 Defend. | date |
| knowbe4_defend.email_event.email.reply_to | Reply to as reported by KnowBe4 Defend. | keyword |
| knowbe4_defend.email_event.email.threat | Threat level given by Defend: suspicious or dangerous. | keyword |
| knowbe4_defend.email_event.email.to | Recipients in the To header. | flattened |
| knowbe4_defend.email_event.email.trust | Trust level of the sender: firstTimeSender, low, medium or high. | keyword |
| knowbe4_defend.email_event.time | Time of the event. | date |

