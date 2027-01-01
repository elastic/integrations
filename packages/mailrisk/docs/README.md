# MailRisk Integration

The MailRisk integration collects the **events of emails reported by users** to MailRisk by [Secure Practice](https://securepractice.co/): reports, content received, risk changes and feedback requests, with the risk assessment, links and attachments of each email.

## What you can do with it

- See which emails users report, and how MailRisk rates them.
- Alert when the risk of a reported email changes to phishing or malware.
- Search the links and attachment hashes of reported emails in your other data.

## Data streams

- **`event`**: Events of the emails reported to MailRisk, for example `email_reported`, `contents_received`, `risk_changed` and `feedback_requested`.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Secure Practice admin portal open [Settings > Security](https://manage.securepractice.co/settings/security).
2. Generate an API key pair for Elastic.
3. Fill in the API key and the API secret.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **MailRisk** and select it.
3. Click **Add MailRisk**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Events hold the headers, links and attachment names of real emails. Limit who can read the data stream.
- An error `401` means that the key or the secret is wrong.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Email events

Events of the emails reported to MailRisk, for example `email_reported`, `contents_received`, `risk_changed` and `feedback_requested`.

An example event for `event` looks as following:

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
    "data_stream": {
        "dataset": "mailrisk.event",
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
                    "extension": "pdf",
                    "hash": {
                        "md5": "d41d8cd98f00b204e9800998ecf8427e",
                        "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    },
                    "mime_type": "application/pdf",
                    "name": "invoice.pdf"
                }
            }
        ],
        "from": {
            "address": [
                "invoice@billing.example.net"
            ]
        },
        "message_id": "a1@billing.example.net",
        "origination_timestamp": "2026-12-01T09:58:00.000Z",
        "reply_to": {
            "address": [
                "pay@example.org"
            ]
        },
        "subject": "Action required: update your payment information"
    },
    "event": {
        "action": "email_reported",
        "category": [
            "email"
        ],
        "dataset": "mailrisk.event",
        "id": "9001",
        "kind": "event",
        "module": "mailrisk",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "mailrisk": {
        "event": {
            "company_id": 2,
            "created_at": "2026-12-01 10:00:00",
            "email": {
                "attachments": [
                    {
                        "content_type": "application/pdf",
                        "download_file": "https://api.mailrisk.com/v1/emails/1698/attachments/1277/export",
                        "extension": "pdf",
                        "filename": "invoice.pdf",
                        "is_inline": false,
                        "md5_hash": "d41d8cd98f00b204e9800998ecf8427e",
                        "sha1_hash": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                        "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        "size_bytes": 34359
                    }
                ],
                "attachments_count": 1,
                "company_id": 2,
                "content_status": "received",
                "feedback_provided": false,
                "feedback_requested": true,
                "from_name": "Accounts Team",
                "headers": [
                    {
                        "key": "Return-Path",
                        "value": "bounce@billing.example.net"
                    }
                ],
                "id": 1698,
                "links": [
                    {
                        "hostname": "login.example.org",
                        "text": "Update",
                        "url": "https://login.example.org/pay"
                    }
                ],
                "links_count": 1,
                "reported_at": "2026-12-01T10:00:00.000Z",
                "reported_risk": 2,
                "reporter_domain": "example.com",
                "sent_at": "2026-12-01T09:58:00.000Z",
                "size_bytes": 48210,
                "spam_score": 5,
                "spf": "none"
            },
            "email_id": 1698
        }
    },
    "related": {
        "hash": [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ],
        "hosts": [
            "login.example.org"
        ],
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "invoice@billing.example.net"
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
        "mailrisk-event"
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
| mailrisk.event.company_id | ID of the company in MailRisk. | keyword |
| mailrisk.event.created_at | Time of the event. | date |
| mailrisk.event.email.assessed_at | Assessed at as reported by MailRisk. | date |
| mailrisk.event.email.assessments | All assessments of the email, with their source and confidence. | flattened |
| mailrisk.event.email.attachments | Attachments of the email. | flattened |
| mailrisk.event.email.attachments_count | Attachments count as reported by MailRisk. | long |
| mailrisk.event.email.category | Category of the risk, for example phishing, scam, targeted or malware. | keyword |
| mailrisk.event.email.checked_at | Checked at as reported by MailRisk. | date |
| mailrisk.event.email.company_id | Company id as reported by MailRisk. | keyword |
| mailrisk.event.email.content_status | Whether MailRisk received the content of the email. | keyword |
| mailrisk.event.email.feedback_provided | Whether feedback was given to the reporter. | boolean |
| mailrisk.event.email.feedback_requested | Whether the reporter asked for feedback. | boolean |
| mailrisk.event.email.from_name | From name as reported by MailRisk. | keyword |
| mailrisk.event.email.headers | Headers of the email. | flattened |
| mailrisk.event.email.id | Id as reported by MailRisk. | keyword |
| mailrisk.event.email.links | Links of the email. | flattened |
| mailrisk.event.email.links_count | Links count as reported by MailRisk. | long |
| mailrisk.event.email.reported_at | Reported at as reported by MailRisk. | date |
| mailrisk.event.email.reported_risk | Risk chosen by the person who reported the email. | long |
| mailrisk.event.email.reporter_domain | Domain of the person who reported the email. | keyword |
| mailrisk.event.email.risk | Risk given to the email. A higher number means a higher risk. | long |
| mailrisk.event.email.risk_source | Source of the risk assessment. | keyword |
| mailrisk.event.email.sent_at | Sent at as reported by MailRisk. | date |
| mailrisk.event.email.size_bytes | Size of the email in bytes. | long |
| mailrisk.event.email.spam_score | Spam score. | long |
| mailrisk.event.email.spf | SPF result. | keyword |
| mailrisk.event.email_id | ID of the email in MailRisk. | keyword |

