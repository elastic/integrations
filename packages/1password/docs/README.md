# 1Password Events Reporting

With [1Password Business](https://support.1password.com/explore/business/), you can send your account activity to your security information and event management (SIEM) system, using the 1Password Events API. 

Get reports about 1Password activity, such as sign-in attempts and item usage, while you manage all your company’s applications and services from a central location.

With 1Password Events Reporting and Elastic SIEM, you can:

-	Control your 1Password data retention
-	Build custom graphs and dashboards
-	Set up custom alerts that trigger specific actions
-	Cross-reference 1Password events with the data from other services

You can set up Events Reporting if you’re an owner or administrator.  
Ready to get started? [Learn how to set up the Elastic Events Reporting integration](https://support.1password.com/events-reporting).

## Collection options

The integration has two ways to collect events:

- **Collect events from 1Password Events API v3** (recommended). Collects every event type from the 1Password Events API v3 as one stream, using an OAuth application. Refer to [Events API v3](#events-api-v3).
- **DEPRECATED - Collect events from 1Password Events API**. Collects sign-in attempts, item usages and audit events from the legacy Events API, using a bearer token. This option is deprecated and will be removed in a future release; it continues to be supported until June 30, 2027. Refer to [Legacy Events API](#legacy-events-api-deprecated).

New integration policies have the v3 option turned on and the legacy option turned off. To move an existing policy from the legacy option to v3, turn on the v3 option alongside the legacy one, wait until events from v3 are arriving, and then turn the legacy option off. When you upgrade an existing policy, Fleet asks you to either turn the v3 option off or enter its client ID and client secret before the upgrade can finish. The legacy option stays as it was, so the current collection is not interrupted. For a step-by-step guide, refer to the [1Password migration guide](https://www.1password.dev/events-api/v3/migrate-from-v2).

## Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it. This functionality is in beta and is subject to change. Beta features are not subject to the support SLA of official GA features.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

## Events API v3

The v3 option collects audit events, sign-in attempts and item usages together into the `1password.audit_events_v3` data stream. There are no separate options for each event type. Each event's `onepassword.category` says what kind of event it is, for example `sign-in` for sign-in attempts and `vault-item-usage` for item usages.

### Set up

1. In your 1Password account, create an OAuth application that uses the client credentials grant and has the **View audit events** permission. Keep its client ID and client secret. The [1Password migration guide](https://www.1password.dev/events-api/v3/migrate-from-v2) explains how.
2. In Kibana, add or edit the 1Password integration and turn on **Collect events from 1Password Events API v3**.
3. Enter the **1Password API URL** for your account's region, and the **Client ID** and **Client Secret** of the OAuth application.

| Region | 1Password API URL |
|---|---|
| 1Password.com | `https://api.1password.com` |
| 1Password Enterprise (ent.1password.com) | `https://api.ent.1password.com` |
| 1Password.ca | `https://api.1password.ca` |
| 1Password.eu | `https://api.1password.eu` |

Enter the URL without a trailing slash; the API paths are added automatically. Events are polled every minute by default, which you can change with the **Interval** setting.

### Which events are collected

The first time it runs, the integration collects events from the period set by **Initial Interval**: the last 30 days by default, which is also the maximum. The Events API keeps events for 120 days, but the first run is limited to 30 days to keep its volume manageable. After that, it continues from the last event it collected, including after an Elastic Agent restart partway through collecting a batch of events. The document ID of each event is derived from its 1Password event ID (`event.id`), so an event collected more than once is stored only once. As 1Password's [polling guidance](https://www.1password.dev/events-api/v3/conventions#continuous-polling) recommends, each poll starts one minute before the last collected event, so events that become searchable late are still collected.

While both the v3 and the legacy options are turned on, events are collected twice, once by each option, and appear on both sets of dashboards. Turn the legacy option off once events from v3 are arriving.

### Differences from the legacy Events API

- **Action names** are new, and the v3 action depends on the legacy object type as well as the legacy action. For example, the legacy `disblmfa` action is `account.mfa.disable` in v3 when it applies to an account, and `user.mfa.disable` when it applies to a user. Update any saved searches, alerts or detection rules that filter on `event.action` or `onepassword.object_type`. 1Password's [legacy event mappings](https://www.1password.dev/events-api/v3/data-availability#legacy-event-mappings) list how each legacy action maps to v3.
- **Some single events became several.** Where one legacy event covered many objects, such as deauthorizing all devices, v3 records one event per object. Adjust rules that count events.
- **v3 has more events.** Activity from newer features and other 1Password products appears only in v3 and has no legacy equivalent.
- **Sign-in attempts** are `sign-in.evaluate` events. Successful sign-ins are included as well as failed ones. The result is in `event.outcome` and `onepassword.outcome.result` (`success`, `failure`, `timeout` or `report`), the reason in `event.reason`, and the stage and second factor in `onepassword.sign_in.*`.
- **Items and vaults** are identified by ID only (`onepassword.item.id`, `onepassword.vault.id`). Events do not include item titles or vault names.
- **Token events from the integration itself.** The integration's access token lasts 15 minutes, so it requests a new one about every 15 minutes, and each request is recorded by 1Password as an `api-access-token.api.create` event. Expect about 96 of these events a day from the integration's own OAuth application.
- **Event targets** are listed in `onepassword.targets`, with each target's `type`, `id` and details. Users, groups, vaults, items and sign-in details are also copied to the corresponding ECS and `onepassword.*` fields.

### Dashboards

The v3 option has its own dashboards: **[Logs 1Password] Audit Events v3**, **[Logs 1Password] Sign-in Attempts v3** and **[Logs 1Password] Item Usages v3**. They are installed with the integration alongside the legacy dashboards.

### Troubleshooting

If the integration cannot collect events, it stores an error document in the `1password.audit_events_v3` data stream. Error documents appear straight away; search for `error.message: *` in Discover. The errors in the table below don't change the agent's health in Fleet, so check for error documents if no events arrive. Rate limits, server errors and network errors when requesting events also mark the integration as degraded on the agent, which can take several minutes to show in Fleet. In every case, the integration retries at the next interval and continues from where it stopped once the problem is fixed.

| Error message contains | Likely cause |
|---|---|
| `POST /v1/oauth/token` ... `invalid_client` | The client ID or client secret is wrong, or the OAuth application is for an account in another region. |
| `POST /v1/oauth/token` with a connection, DNS or certificate error | The API URL is wrong, or the agent cannot reach it, for example because of a proxy or firewall. |
| `GET /v3/accounts/-/audit-events: 401 Unauthorized` | The access token was not accepted, or the Events API v3 is not turned on for the account. Check the client ID, client secret and API URL. |
| `GET /v3/accounts/-/audit-events: 403 Forbidden` ... `View audit events permission` | The OAuth application does not have the **View audit events** permission. |
| `response is not a JSON object with a results list` | Something between the agent and 1Password, such as a proxy, returned a page that is not from the Events API. |

*Exported fields*

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Input type. | keyword |
| onepassword.actor.linked_account.domain | The domain of the linked account. | keyword |
| onepassword.actor.linked_account.id | The ID of the account linked to the actor's account. | keyword |
| onepassword.actor.linked_account.name | The name of the linked account. | keyword |
| onepassword.actor.linked_account.state | The state of the linked account. | keyword |
| onepassword.actor.linked_account.type | The type of the linked account. | keyword |
| onepassword.actor.type | The type of the actor, such as user or oauth-app. | keyword |
| onepassword.category | The category of the event, such as vault, user, group, sign-in or vault-item-usage. | keyword |
| onepassword.context.client.name | The name of the 1Password app used. | keyword |
| onepassword.context.client.version | The version of the 1Password app used. | keyword |
| onepassword.context.device.name | The name of the device used. | keyword |
| onepassword.context.origin | Where the event originated. | keyword |
| onepassword.context.session.id | The ID of the session used. | keyword |
| onepassword.context.session.login_time | When the session started. | date |
| onepassword.correlation_id | The ID shared by events that are part of the same operation. | keyword |
| onepassword.diff.new_value | The value after the change. | flattened |
| onepassword.diff.old_value | The value before the change. | flattened |
| onepassword.diff.type | The type of change. | keyword |
| onepassword.insert_time | When 1Password stored the event. The event time, create_time, is in @timestamp. | date |
| onepassword.item.id | The ID of the first vault item target. | keyword |
| onepassword.item.version | The version of the first vault item target. | long |
| onepassword.outcome.reason | Why the action had this result, such as firewall-rule-blocked. | keyword |
| onepassword.outcome.result | The result of the action, one of success, failure, report or timeout. | keyword |
| onepassword.sign_in.factor | The second factor used at the mfa stage, such as totp, webauthn, duo, email-code or device-secret. | keyword |
| onepassword.sign_in.firewall_rule_type | The type of the firewall rule that matched, one of ip, continent, country, anonymous or all. | keyword |
| onepassword.sign_in.firewall_rule_value | The value of the firewall rule that matched, such as a country code or an IP address. | keyword |
| onepassword.sign_in.stage | The sign-in stage the attempt reached, one of firewall, client-version, credentials, sso or mfa. | keyword |
| onepassword.targets.id | The ID of the target. | keyword |
| onepassword.targets.payload | The details of the target. Its fields depend on the target type. | flattened |
| onepassword.targets.type | The type of the target, such as vault, vault-item, user, group, sign-in or service-account. | keyword |
| onepassword.vault.id | The ID of the first vault target. | keyword |
| onepassword.vault.type | The type of the first vault target. | keyword |


An example event for `audit_events_v3` looks as following:

```json
{
    "@timestamp": "2026-11-02T18:36:31.000Z",
    "agent": {
        "ephemeral_id": "1edd7fbb-03a9-480e-9af4-11c93fa8c5a7",
        "id": "b7ddb2d1-048c-4948-87e2-b2ebad8d78de",
        "name": "elastic-agent-74900",
        "type": "filebeat",
        "version": "9.5.3"
    },
    "data_stream": {
        "dataset": "1password.audit_events_v3",
        "namespace": "79430",
        "type": "logs"
    },
    "device": {
        "id": "6dcf2qshbtsudgh7boicntzopz",
        "model": {
            "name": "149.0.7827.22"
        }
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "b7ddb2d1-048c-4948-87e2-b2ebad8d78de",
        "snapshot": false,
        "version": "9.5.3"
    },
    "event": {
        "action": "vault.access.update",
        "agent_id_status": "verified",
        "category": [
            "configuration"
        ],
        "created": "2026-10-28T03:10:27.587Z",
        "dataset": "1password.audit_events_v3",
        "id": "77AHJJ6N65LNCKSZ2VDHLQTUAT",
        "ingested": "2026-10-28T03:10:31Z",
        "kind": "event",
        "module": "1password",
        "original": "{\"action\":\"vault.access.update\",\"actor\":{\"email\":\"alice.johnson@example.com\",\"id\":\"FHZDCDORVIJ47FIAWB7YG7ALGV\",\"name\":\"Alice Johnson\",\"type\":\"user\"},\"category\":\"vault\",\"context\":{\"account\":{\"id\":\"VCPJSNCVKVZT32DXYFI4JTW5N4\",\"name\":\"Example Corp\"},\"client\":{\"name\":\"1Password Extension\",\"version\":\"81224010\"},\"device\":{\"id\":\"6dcf2qshbtsudgh7boicntzopz\",\"model\":\"149.0.7827.22\",\"name\":\"Chrome extension\"},\"location\":{\"city\":\"Toronto\",\"ip_address\":\"192.0.2.10\",\"latitude\":43.65,\"longitude\":-79.38,\"region_code\":\"CA\"},\"origin\":\"password_manager\",\"os\":{\"name\":\"MacOSX\",\"version\":\"26.5.0\"},\"session\":{\"id\":\"DOTGR7LAAXFUK3Q6R6227YNBV5\",\"login_time\":\"2026-11-02T18:29:46.871840158Z\"},\"user_agent\":\"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36\"},\"correlation_id\":\"XHWWZ2RPWKZQHUI6M4UJRIYIRZ\",\"create_time\":\"2026-11-02T18:36:31Z\",\"diff\":{\"new_value\":{\"acl\":15730674},\"old_value\":{\"acl\":15730672},\"type\":\"user-vault-access-change\"},\"id\":\"77AHJJ6N65LNCKSZ2VDHLQTUAT\",\"insert_time\":\"2026-11-02T18:36:31.883698939Z\",\"outcome\":{\"reason\":\"\",\"result\":\"success\"},\"targets\":[{\"id\":\"t3wxiekrv5ykjpghityroc5xxc\",\"type\":\"vault\",\"vault\":{\"id\":\"t3wxiekrv5ykjpghityroc5xxc\",\"type\":\"U\",\"type_description\":\"user-created\"}},{\"id\":\"PLTUBKP2TVP52DD44KV7L75GYJ\",\"type\":\"user\",\"user\":{\"email\":\"bob.smith@example.com\",\"id\":\"PLTUBKP2TVP52DD44KV7L75GYJ\",\"name\":\"Bob Smith\"}}]}",
        "outcome": "success",
        "type": [
            "change"
        ]
    },
    "host": {
        "os": {
            "name": "MacOSX",
            "version": "26.5.0"
        }
    },
    "input": {
        "type": "cel"
    },
    "onepassword": {
        "actor": {
            "type": "user"
        },
        "category": "vault",
        "context": {
            "client": {
                "name": "1Password Extension",
                "version": "81224010"
            },
            "device": {
                "name": "Chrome extension"
            },
            "origin": "password_manager",
            "session": {
                "id": "DOTGR7LAAXFUK3Q6R6227YNBV5",
                "login_time": "2026-11-02T18:29:46.871Z"
            }
        },
        "correlation_id": "XHWWZ2RPWKZQHUI6M4UJRIYIRZ",
        "diff": {
            "new_value": {
                "acl": "15730674"
            },
            "old_value": {
                "acl": "15730672"
            },
            "type": "user-vault-access-change"
        },
        "insert_time": "2026-11-02T18:36:31.883Z",
        "outcome": {
            "result": "success"
        },
        "targets": {
            "id": [
                "t3wxiekrv5ykjpghityroc5xxc",
                "PLTUBKP2TVP52DD44KV7L75GYJ"
            ],
            "payload": [
                {
                    "id": "t3wxiekrv5ykjpghityroc5xxc",
                    "type": "U",
                    "type_description": "user-created"
                },
                {
                    "email": "bob.smith@example.com",
                    "id": "PLTUBKP2TVP52DD44KV7L75GYJ",
                    "name": "Bob Smith"
                }
            ],
            "type": [
                "vault",
                "user"
            ]
        },
        "vault": {
            "id": "t3wxiekrv5ykjpghityroc5xxc",
            "type": "U"
        }
    },
    "organization": {
        "id": "VCPJSNCVKVZT32DXYFI4JTW5N4",
        "name": "Example Corp"
    },
    "related": {
        "ip": [
            "192.0.2.10"
        ],
        "user": [
            "FHZDCDORVIJ47FIAWB7YG7ALGV",
            "alice.johnson@example.com",
            "Alice Johnson",
            "PLTUBKP2TVP52DD44KV7L75GYJ",
            "bob.smith@example.com",
            "Bob Smith"
        ]
    },
    "source": {
        "as": {
            "number": 64500,
            "organization": {
                "name": "Documentation ASN"
            }
        },
        "geo": {
            "city_name": "Las Vegas",
            "continent_name": "North America",
            "country_iso_code": "US",
            "country_name": "United States",
            "location": {
                "coordinates": [
                    -115.13722007162869,
                    36.17496999911964
                ],
                "type": "Point"
            },
            "region_iso_code": "US-NV",
            "region_name": "Nevada"
        },
        "ip": "192.0.2.10"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "1password-audit_events_v3"
    ],
    "user": {
        "email": "alice.johnson@example.com",
        "full_name": "Alice Johnson",
        "id": "FHZDCDORVIJ47FIAWB7YG7ALGV",
        "name": "Alice Johnson",
        "target": {
            "email": "bob.smith@example.com",
            "full_name": "Bob Smith",
            "id": "PLTUBKP2TVP52DD44KV7L75GYJ",
            "name": "Bob Smith"
        }
    },
    "user_agent": {
        "device": {
            "name": "Mac"
        },
        "name": "Chrome",
        "original": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
        "os": {
            "full": "Mac OS X 10.15.7",
            "name": "Mac OS X",
            "version": "10.15.7"
        },
        "version": "149.0.0.0"
    }
}
```

## Legacy Events API (deprecated)

The legacy option collects from the legacy 1Password Events API into three data streams, one per event type. It is deprecated and will be removed in a future release; it continues to be supported until June 30, 2027. Use [Events API v3](#events-api-v3) instead.

### Sign-in Attempts

Use the 1Password Events API to retrieve information about sign-in attempts. Events include the name and IP address of the user who attempted to sign in to the account, when the attempt was made, and – for failed attempts – the cause of the failure.

*Exported fields*

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| input.type | Input type | keyword |
| onepassword.client.app_name | The name of the 1Password app that attempted to sign in to the account | keyword |
| onepassword.client.app_version | The version number of the 1Password app | keyword |
| onepassword.client.platform_name | The name of the platform running the 1Password app | keyword |
| onepassword.client.platform_version | The version of the browser or computer where the 1Password app is installed, or the CPU of the machine where the 1Password command-line tool is installed | keyword |
| onepassword.country | The country code of the event. Uses the ISO 3166 standard | keyword |
| onepassword.details.value |  | keyword |
| onepassword.session_uuid | The UUID of the session that created the event | keyword |
| onepassword.type | Details about the sign-in attempt | keyword |
| onepassword.uuid | The UUID of the event | keyword |


An example event for `signin_attempts` looks as following:

```json
{
    "@timestamp": "2021-08-11T14:28:03.000Z",
    "agent": {
        "ephemeral_id": "7146c8a3-c8cb-4152-b892-12bade87826e",
        "id": "8800e061-afac-4f4c-b4b5-fc97252b0998",
        "name": "elastic-agent-61982",
        "type": "filebeat",
        "version": "8.19.4"
    },
    "data_stream": {
        "dataset": "1password.signin_attempts",
        "namespace": "89254",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "8800e061-afac-4f4c-b4b5-fc97252b0998",
        "snapshot": false,
        "version": "8.19.4"
    },
    "event": {
        "action": "success",
        "agent_id_status": "verified",
        "category": [
            "authentication"
        ],
        "created": "2026-09-01T10:40:58.630Z",
        "dataset": "1password.signin_attempts",
        "ingested": "2026-09-01T10:41:01Z",
        "kind": "event",
        "original": "{\"category\":\"success\",\"client\":{\"app_name\":\"1Password Browser Extension\",\"app_version\":\"1109\",\"ip_address\":\"1.1.1.1\",\"os_name\":\"Android\",\"os_version\":\"10\",\"platform_name\":\"Chrome\",\"platform_version\":\"93.0.4577.62\"},\"country\":\"AR\",\"details\":null,\"session_uuid\":\"UED4KFZ5BH37IQWTJ7LG4VPWK7\",\"target_user\":{\"email\":\"email@1password.com\",\"name\":\"Name\",\"uuid\":\"OJQGU46KAPROEJLCK674RHSAY5\"},\"timestamp\":\"2021-08-11T14:28:03Z\",\"type\":\"credentials_ok\",\"uuid\":\"HGIF4OEWXDTVWKEQDIWTKV26HU\"}",
        "outcome": "success",
        "type": [
            "info"
        ]
    },
    "host": {
        "os": {
            "name": "Android",
            "version": "10"
        }
    },
    "input": {
        "type": "httpjson"
    },
    "onepassword": {
        "client": {
            "app_name": "1Password Browser Extension",
            "app_version": "1109",
            "platform_name": "Chrome",
            "platform_version": "93.0.4577.62"
        },
        "country": "AR",
        "session_uuid": "UED4KFZ5BH37IQWTJ7LG4VPWK7",
        "type": "credentials_ok",
        "uuid": "HGIF4OEWXDTVWKEQDIWTKV26HU"
    },
    "related": {
        "ip": [
            "1.1.1.1"
        ],
        "user": [
            "OJQGU46KAPROEJLCK674RHSAY5",
            "email@1password.com",
            "Name"
        ]
    },
    "source": {
        "ip": "1.1.1.1"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "1password-signin_attempts"
    ],
    "user": {
        "email": "email@1password.com",
        "full_name": "Name",
        "id": "OJQGU46KAPROEJLCK674RHSAY5",
        "name": "Name"
    }
}
```

### Item Usages

This uses the 1Password Events API to retrieve information about items in shared vaults that have been modified, accessed, or used. Events include the name and IP address of the user who accessed the item, when it was accessed, and the vault where the item is stored.

*Exported fields*

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| input.type | Input type | keyword |
| onepassword.client.app_name | The name of the 1Password app the item was accessed from | keyword |
| onepassword.client.app_version | The version number of the 1Password app | keyword |
| onepassword.client.platform_name | The name of the platform the item was accessed from | keyword |
| onepassword.client.platform_version | The version of the browser or computer where the 1Password app is installed, or the CPU of the machine where the 1Password command-line tool is installed | keyword |
| onepassword.item_uuid | The UUID of the item that was accessed | keyword |
| onepassword.used_version | The version of the item that was accessed | integer |
| onepassword.uuid | The UUID of the event | keyword |
| onepassword.vault_uuid | The UUID of the vault the item is in | keyword |


An example event for `item_usages` looks as following:

```json
{
    "@timestamp": "2021-08-30T18:57:42.484Z",
    "agent": {
        "ephemeral_id": "d0811992-62ae-4721-95ab-2d54d99b20ff",
        "id": "6dcb65e0-ec8f-40a4-9734-c1c58c028546",
        "name": "elastic-agent-56944",
        "type": "filebeat",
        "version": "8.19.4"
    },
    "data_stream": {
        "dataset": "1password.item_usages",
        "namespace": "36960",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "6dcb65e0-ec8f-40a4-9734-c1c58c028546",
        "snapshot": false,
        "version": "8.19.4"
    },
    "event": {
        "action": "reveal",
        "agent_id_status": "verified",
        "category": [
            "file"
        ],
        "created": "2026-09-01T10:40:08.373Z",
        "dataset": "1password.item_usages",
        "ingested": "2026-09-01T10:40:11Z",
        "kind": "event",
        "original": "{\"action\":\"reveal\",\"client\":{\"app_name\":\"1Password Browser Extension\",\"app_version\":\"1109\",\"ip_address\":\"1.1.1.1\",\"os_name\":\"Android\",\"os_version\":\"10\",\"platform_name\":\"Chrome\",\"platform_version\":\"93.0.4577.62\"},\"item_uuid\":\"bvwmmwxisuca7wbehrbyqhag54\",\"location\":{\"city\":\"Toronto\",\"country\":\"Canada\",\"latitude\":43.64,\"longitude\":-79.433,\"region\":\"Ontario\"},\"timestamp\":\"2021-08-30T18:57:42.484Z\",\"used_version\":1,\"user\":{\"email\":\"email@1password.com\",\"name\":\"Name\",\"uuid\":\"OJQGU46KAPROEJLCK674RHSAY5\"},\"uuid\":\"MCQODBBWJD5HISKYNP3HJPV2DV\",\"vault_uuid\":\"jaqxqf5qylslqiitnduawrndc5\"}",
        "type": [
            "access"
        ]
    },
    "host": {
        "os": {
            "name": "Android",
            "version": "10"
        }
    },
    "input": {
        "type": "httpjson"
    },
    "onepassword": {
        "client": {
            "app_name": "1Password Browser Extension",
            "app_version": "1109",
            "platform_name": "Chrome",
            "platform_version": "93.0.4577.62"
        },
        "item_uuid": "bvwmmwxisuca7wbehrbyqhag54",
        "used_version": 1,
        "uuid": "MCQODBBWJD5HISKYNP3HJPV2DV",
        "vault_uuid": "jaqxqf5qylslqiitnduawrndc5"
    },
    "related": {
        "ip": [
            "1.1.1.1"
        ],
        "user": [
            "OJQGU46KAPROEJLCK674RHSAY5",
            "email@1password.com",
            "Name"
        ]
    },
    "source": {
        "ip": "1.1.1.1"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "1password-item_usages"
    ],
    "user": {
        "email": "email@1password.com",
        "full_name": "Name",
        "id": "OJQGU46KAPROEJLCK674RHSAY5",
        "name": "Name"
    }
}
```


### Audit Events

This uses the 1Password Events API to retrieve information about audit events. Events includes information about actions performed by team members such as account updates, access and invitations, device authorization, changes to vault permissions, and more. 

*Exported fields*

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| input.type | Input type | keyword |
| onepassword.actor_details.email | The email of the actor. | keyword |
| onepassword.actor_details.name | The name of the actor. | keyword |
| onepassword.actor_details.uuid | The UUID of the actor. | keyword |
| onepassword.actor_uuid | The UUID of the actor. | keyword |
| onepassword.aux_details.email | The email of the aux resource. | keyword |
| onepassword.aux_details.name | The name of the aux resource. | keyword |
| onepassword.aux_details.uuid | The UUID of the aux resource. | keyword |
| onepassword.aux_id | Any auxilary id related to the event. | long |
| onepassword.aux_info | Any auxilary info related to the event. | text |
| onepassword.aux_uuid | Any auxilary uuid related to the event. | keyword |
| onepassword.object_details.email | The email of the object. | keyword |
| onepassword.object_details.name | The name of the object. | keyword |
| onepassword.object_details.uuid | The UUID of the object. | keyword |
| onepassword.object_type | The type of object changed by the event. | keyword |
| onepassword.object_uuid | The UUID of the object changed by the event. | keyword |
| onepassword.session.device_uuid | The device uuid of the session used to create the event. | keyword |
| onepassword.session.login_time | The login time of the session used to create the event. | date |
| onepassword.session.uuid | The session uuid of the session used to create the event. | keyword |
| onepassword.uuid | The UUID of the event. | keyword |


An example event for `audit_events` looks as following:

```json
{
    "@timestamp": "2022-10-24T21:16:52.827Z",
    "agent": {
        "ephemeral_id": "630e6b4a-7d76-4b43-b7c8-30c96b2a7b46",
        "id": "564d4d16-1a3c-4d71-a086-de76db4f8071",
        "name": "elastic-agent-21879",
        "type": "filebeat",
        "version": "8.19.4"
    },
    "data_stream": {
        "dataset": "1password.audit_events",
        "namespace": "61345",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "564d4d16-1a3c-4d71-a086-de76db4f8071",
        "snapshot": false,
        "version": "8.19.4"
    },
    "event": {
        "action": "suspend",
        "agent_id_status": "verified",
        "category": [
            "configuration"
        ],
        "created": "2026-09-01T10:39:20.441Z",
        "dataset": "1password.audit_events",
        "ingested": "2026-09-01T10:39:23Z",
        "kind": "event",
        "original": "{\"action\":\"suspend\",\"actor_uuid\":\"GLF6WUEKS5CSNDJ2OG6TCZD3M4\",\"location\":{\"city\":\"Toronto\",\"country\":\"Canada\",\"latitude\":43.64,\"longitude\":-79.433,\"region\":\"Ontario\"},\"object_type\":\"user\",\"object_uuid\":\"ZRQCUD6A65AKHFETOUFO7NL4OM\",\"session\":{\"device_uuid\":\"rqtd557fn2husnstp5nc66w2xa\",\"ip\":\"89.160.20.156\",\"login_time\":\"2022-10-24T21:07:34.703106271Z\",\"uuid\":\"ODOHXUYQCJBUJKRGZNNPBJURPE\"},\"timestamp\":\"2022-10-24T21:16:52.827288935Z\",\"uuid\":\"3UQOGUC7DVOCN4OZP2MDKHFLSG\"}",
        "type": [
            "access"
        ]
    },
    "input": {
        "type": "httpjson"
    },
    "onepassword": {
        "object_type": "user",
        "object_uuid": "ZRQCUD6A65AKHFETOUFO7NL4OM",
        "session": {
            "device_uuid": "rqtd557fn2husnstp5nc66w2xa",
            "login_time": "2022-10-24T21:07:34.703106271Z",
            "uuid": "ODOHXUYQCJBUJKRGZNNPBJURPE"
        },
        "uuid": "3UQOGUC7DVOCN4OZP2MDKHFLSG"
    },
    "related": {
        "ip": [
            "89.160.20.156"
        ],
        "user": [
            "GLF6WUEKS5CSNDJ2OG6TCZD3M4",
            "ZRQCUD6A65AKHFETOUFO7NL4OM"
        ]
    },
    "source": {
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
        "ip": "89.160.20.156"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "1password-audit_events"
    ],
    "user": {
        "id": "GLF6WUEKS5CSNDJ2OG6TCZD3M4"
    }
}
```
