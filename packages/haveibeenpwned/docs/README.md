# Have I Been Pwned Integration

The Have I Been Pwned (HIBP) integration tells you which accounts of your verified domains appear in known data
breaches, through the [HIBP API v3](https://haveibeenpwned.com/API/v3) domain search, and keeps the breach catalog up to date so
breach details (date, data classes, size) can be joined in Kibana or used for enrichment.

## What you can do with it

- Find which employee accounts appear in public data breaches.
- Trigger password resets or MFA reviews for exposed accounts.
- Enrich investigations with breach dates and exposed data classes.

## Data streams

- **`domain_breach`**: One document per breached account and breach for each verified domain. The document ID is derived from the address and the breach name, so re-runs do not duplicate them.
- **`breach`**: New and updated breaches of the public HIBP catalog.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Buy an API key at https://haveibeenpwned.com/API/Key with a plan that covers the size of your domains.
2. Verify each domain in the [HIBP domain search dashboard](https://haveibeenpwned.com/DomainSearch).
3. List the verified domains in the **Domains** setting. Domains are queried one per request to respect the rate limit of your plan.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Have I Been Pwned** and select it.
3. Click **Add Have I Been Pwned**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Domain breaches

One document per breached account and breach for each verified domain. The document ID is derived from the address and the breach name, so re-runs do not duplicate them.

An example event for `domain_breach` looks as following:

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
        "dataset": "haveibeenpwned.domain_breach",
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
            "threat"
        ],
        "dataset": "haveibeenpwned.domain_breach",
        "kind": "alert",
        "module": "haveibeenpwned",
        "reference": "ExampleShop",
        "type": [
            "indicator"
        ]
    },
    "haveibeenpwned": {
        "domain_breach": {
            "alias": "jane.doe",
            "breach": "ExampleShop",
            "domain": "example.com",
            "email": "jane.doe@example.com"
        }
    },
    "input": {
        "type": "cel"
    },
    "message": "jane.doe@example.com appears in the ExampleShop breach",
    "related": {
        "user": [
            "jane.doe@example.com",
            "jane.doe"
        ]
    },
    "tags": [
        "forwarded",
        "haveibeenpwned-domain_breach"
    ],
    "user": {
        "domain": "example.com",
        "email": "jane.doe@example.com",
        "name": "jane.doe"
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
| haveibeenpwned.domain_breach.alias | Alias as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.domain_breach.breach | Breach as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.domain_breach.domain | Domain as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.domain_breach.email | Email as reported by Have I Been Pwned. | keyword |
| input.type | Type of filebeat input. | keyword |


### Breach catalog

New and updated breaches of the public HIBP catalog.

An example event for `breach` looks as following:

```json
{
    "@timestamp": "2026-11-28T08:15:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "haveibeenpwned.breach",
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
            "threat"
        ],
        "dataset": "haveibeenpwned.breach",
        "id": "ExampleShop",
        "kind": "enrichment",
        "module": "haveibeenpwned",
        "start": "2026-10-04T00:00:00.000Z",
        "type": [
            "indicator"
        ]
    },
    "haveibeenpwned": {
        "breach": {
            "added_date": "2026-11-28T08:15:00Z",
            "breach_date": "2026-10-04",
            "data_classes": [
                "Email addresses",
                "Passwords",
                "Phone numbers"
            ],
            "description": "In October 2026, Example Shop suffered a breach exposing customer records.",
            "domain": "exampleshop.example",
            "is_fabricated": false,
            "is_malware": false,
            "is_retired": false,
            "is_sensitive": false,
            "is_spam_list": false,
            "is_stealer_log": false,
            "is_subscription_free": false,
            "is_verified": true,
            "logo_path": "https://logos.haveibeenpwned.com/ExampleShop.png",
            "modified_date": "2026-11-28T08:15:00Z",
            "name": "ExampleShop",
            "pwn_count": 1520000,
            "title": "Example Shop"
        }
    },
    "input": {
        "type": "cel"
    },
    "message": "Example Shop",
    "tags": [
        "forwarded",
        "haveibeenpwned-breach"
    ],
    "url": {
        "domain": "exampleshop.example"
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
| haveibeenpwned.breach.added_date | Added date as reported by Have I Been Pwned. | date |
| haveibeenpwned.breach.breach_date | Breach date as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.breach.data_classes | Data classes as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.breach.description | Description as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.breach.domain | Domain as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.breach.is_fabricated | Is fabricated as reported by Have I Been Pwned. | boolean |
| haveibeenpwned.breach.is_malware | Is malware as reported by Have I Been Pwned. | boolean |
| haveibeenpwned.breach.is_retired | Is retired as reported by Have I Been Pwned. | boolean |
| haveibeenpwned.breach.is_sensitive | Is sensitive as reported by Have I Been Pwned. | boolean |
| haveibeenpwned.breach.is_spam_list | Is spam list as reported by Have I Been Pwned. | boolean |
| haveibeenpwned.breach.is_stealer_log | Is stealer log as reported by Have I Been Pwned. | boolean |
| haveibeenpwned.breach.is_subscription_free | Is subscription free as reported by Have I Been Pwned. | boolean |
| haveibeenpwned.breach.is_verified | Is verified as reported by Have I Been Pwned. | boolean |
| haveibeenpwned.breach.logo_path | Logo path as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.breach.modified_date | Modified date as reported by Have I Been Pwned. | date |
| haveibeenpwned.breach.name | Name as reported by Have I Been Pwned. | keyword |
| haveibeenpwned.breach.pwn_count | Pwn count as reported by Have I Been Pwned. | long |
| haveibeenpwned.breach.title | Title as reported by Have I Been Pwned. | keyword |
| input.type | Type of filebeat input. | keyword |

