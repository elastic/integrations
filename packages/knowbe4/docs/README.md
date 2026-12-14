# KnowBe4 Integration

The KnowBe4 integration collects two snapshots from the [KnowBe4 Reporting API](https://developer.knowbe4.com/rest/reporting):

- **Phishing security tests**: each campaign with delivered, opened, clicked, data-entered and reported counts and the phish-prone percentage.
- **Users**: each user with phish-prone percentage and **current risk score**.

With user risk scores in Elastic, analysts can raise the priority of alerts that involve high-risk users, and security awareness
teams can follow click and report rates next to real phishing detections.

## What you can do with it

- Raise the priority of alerts involving high-risk users.
- Follow phishing test click and report rates over time.
- Combine awareness results with real phishing detections.

## Data streams

- **`phishing_test`**: Snapshot of phishing security tests and their results.
- **`user`**: Snapshot of users with their phish-prone percentage and current risk score.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the KnowBe4 console go to **Account Settings > Account Integrations > API** and enable the **Reporting API**.
2. Copy the Reporting API key and select the API URL of your region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **KnowBe4** and select it.
3. Click **Add KnowBe4**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Phishing security tests

Snapshot of phishing security tests and their results.

An example event for `phishing_test` looks as following:

```json
{
    "@timestamp": "2026-11-20T16:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "knowbe4.phishing_test",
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
        "action": "Closed",
        "category": [
            "email"
        ],
        "dataset": "knowbe4.phishing_test",
        "id": "1",
        "kind": "state",
        "module": "knowbe4",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "knowbe4": {
        "phishing_test": {
            "attachment_open_count": 3,
            "bounced_count": 0,
            "campaign_id": 242333,
            "categories": [
                {
                    "category_id": 4237,
                    "name": "Current Events"
                }
            ],
            "clicked_count": 20,
            "data_entered_count": 2,
            "delivered_count": 4,
            "duration": 3,
            "groups": [
                {
                    "group_id": 16342,
                    "name": "Corporate Employees"
                }
            ],
            "landing_page": {
                "id": 1842,
                "name": "SEI Landing Page"
            },
            "macro_enabled_count": 0,
            "name": "Corporate Test - December",
            "opened_count": 24,
            "phish_prone_percentage": 0.5,
            "pst_id": 1,
            "qr_code_scanned_count": 0,
            "replied_count": 0,
            "reported_count": 6,
            "scheduled_count": 42,
            "started_at": "2026-11-20T16:00:00.000Z",
            "status": "Closed",
            "template": {
                "id": 11428,
                "name": "Holiday Party Invite"
            }
        }
    },
    "message": "Phishing test Corporate Test - December: 20 clicks, 6 reports",
    "tags": [
        "forwarded",
        "knowbe4-phishing_test"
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
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| knowbe4.phishing_test.attachment_open_count | Attachment open count as reported by KnowBe4. | long |
| knowbe4.phishing_test.bounced_count | Bounced count as reported by KnowBe4. | long |
| knowbe4.phishing_test.campaign_id | Campaign id as reported by KnowBe4. | keyword |
| knowbe4.phishing_test.categories | Categories as reported by KnowBe4. | flattened |
| knowbe4.phishing_test.clicked_count | Clicked count as reported by KnowBe4. | long |
| knowbe4.phishing_test.data_entered_count | Recipients who entered data on the landing page. | long |
| knowbe4.phishing_test.delivered_count | Delivered count as reported by KnowBe4. | long |
| knowbe4.phishing_test.duration | Duration as reported by KnowBe4. | long |
| knowbe4.phishing_test.groups | Groups as reported by KnowBe4. | flattened |
| knowbe4.phishing_test.landing_page.id | Id as reported by KnowBe4. | keyword |
| knowbe4.phishing_test.landing_page.name | Name as reported by KnowBe4. | keyword |
| knowbe4.phishing_test.macro_enabled_count | Macro enabled count as reported by KnowBe4. | long |
| knowbe4.phishing_test.name | Name as reported by KnowBe4. | keyword |
| knowbe4.phishing_test.opened_count | Opened count as reported by KnowBe4. | long |
| knowbe4.phishing_test.phish_prone_percentage | Share of recipients who fell for the test. | double |
| knowbe4.phishing_test.pst_id | Pst id as reported by KnowBe4. | keyword |
| knowbe4.phishing_test.qr_code_scanned_count | Qr code scanned count as reported by KnowBe4. | long |
| knowbe4.phishing_test.replied_count | Replied count as reported by KnowBe4. | long |
| knowbe4.phishing_test.reported_count | Reported count as reported by KnowBe4. | long |
| knowbe4.phishing_test.scheduled_count | Scheduled count as reported by KnowBe4. | long |
| knowbe4.phishing_test.started_at | Started at as reported by KnowBe4. | date |
| knowbe4.phishing_test.status | Status as reported by KnowBe4. | keyword |
| knowbe4.phishing_test.template.id | Id as reported by KnowBe4. | keyword |
| knowbe4.phishing_test.template.name | Name as reported by KnowBe4. | keyword |


### Users

Snapshot of users with their phish-prone percentage and current risk score.

An example event for `user` looks as following:

```json
{
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "knowbe4.user",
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
            "iam"
        ],
        "dataset": "knowbe4.user",
        "kind": "state",
        "module": "knowbe4",
        "risk_score": 45.6,
        "type": [
            "user",
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "knowbe4": {
        "user": {
            "current_risk_score": 45.6,
            "department": "Sales",
            "division": "Sales",
            "email": "wmarcoux@example.com",
            "employee_number": "19425",
            "first_name": "William",
            "groups": [
                3264
            ],
            "id": 667542,
            "job_title": "VP of Sales",
            "joined_on": "2026-04-28T14:28:09.000Z",
            "language": "French",
            "last_name": "Marcoux",
            "last_sign_in": "2026-11-30T16:51:21.000Z",
            "location": "Paris",
            "manager_email": "mscott@example.com",
            "manager_name": "Michael Scott",
            "organization": "Example Corp",
            "phish_prone_percentage": 14.235,
            "provisioning_managed": false,
            "status": "active"
        }
    },
    "related": {
        "user": [
            "wmarcoux@example.com"
        ]
    },
    "tags": [
        "forwarded",
        "knowbe4-user"
    ],
    "user": {
        "email": "wmarcoux@example.com",
        "full_name": "William Marcoux",
        "id": "667542",
        "name": "wmarcoux@example.com"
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
| input.type | Type of filebeat input. | keyword |
| knowbe4.user.current_risk_score | KnowBe4 Virtual Risk Officer risk score of the user (0-100). | double |
| knowbe4.user.department | Department as reported by KnowBe4. | keyword |
| knowbe4.user.division | Division as reported by KnowBe4. | keyword |
| knowbe4.user.email | Email as reported by KnowBe4. | keyword |
| knowbe4.user.employee_number | Employee number as reported by KnowBe4. | keyword |
| knowbe4.user.first_name | First name as reported by KnowBe4. | keyword |
| knowbe4.user.groups | Groups as reported by KnowBe4. | long |
| knowbe4.user.id | Id as reported by KnowBe4. | keyword |
| knowbe4.user.job_title | Job title as reported by KnowBe4. | keyword |
| knowbe4.user.joined_on | Joined on as reported by KnowBe4. | date |
| knowbe4.user.language | Language as reported by KnowBe4. | keyword |
| knowbe4.user.last_name | Last name as reported by KnowBe4. | keyword |
| knowbe4.user.last_sign_in | Last sign in as reported by KnowBe4. | date |
| knowbe4.user.location | Location as reported by KnowBe4. | keyword |
| knowbe4.user.manager_email | Manager email as reported by KnowBe4. | keyword |
| knowbe4.user.manager_name | Manager name as reported by KnowBe4. | keyword |
| knowbe4.user.organization | Organization as reported by KnowBe4. | keyword |
| knowbe4.user.phish_prone_percentage | Phish prone percentage as reported by KnowBe4. | double |
| knowbe4.user.provisioning_managed | Provisioning managed as reported by KnowBe4. | boolean |
| knowbe4.user.status | Status as reported by KnowBe4. | keyword |

