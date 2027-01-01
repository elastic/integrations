# Dropbox Business Integration

The Dropbox Business integration collects the **team events** of a Dropbox team: sign-ins, file operations, sharing, members, devices, apps and policies, from the [Dropbox Business API](https://www.dropbox.com/developers/documentation/http/teams#team_log-get_events).

## What you can do with it

- Detect failed sign-ins and sign-ins from unusual countries.
- Find who shared a file outside the team.
- Audit changes to administrator roles, devices and linked apps.

## Data streams

- **`event`**: Events of the Dropbox team.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the [Dropbox App Console](https://www.dropbox.com/developers/apps) create an app with **Scoped access** and **Full Dropbox**.
2. In **Permissions**, select the team scope `events.read` and submit.
3. As a team administrator, open `https://www.dropbox.com/oauth2/authorize?client_id=<APP_KEY>&response_type=code&token_access_type=offline` and accept.
4. Exchange the code for a refresh token, as described in the [OAuth guide](https://developers.dropbox.com/oauth-guide).
5. Fill in the app key as the client ID, the app secret as the client secret, and the refresh token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Dropbox Business** and select it.
3. Click **Add Dropbox Business**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An error on `/oauth2/token` means that the app key, the app secret or the refresh token is wrong or revoked.
- `missing_scope`: the app does not have the `events.read` scope. Add it, then create a new refresh token.
- Dropbox can add some events to the log a few minutes late.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Team events

Events of the Dropbox team.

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
        "dataset": "dropbox_business.event",
        "namespace": "default",
        "type": "logs"
    },
    "dropbox_business": {
        "event": {
            "actor": {
                "tag": "user",
                "user": {
                    "tag": "team_member",
                    "team_member_id": "dbmid:AAFoi-tmvRuQR0jU-3fN"
                }
            },
            "context": {
                "tag": "team"
            },
            "details": {
                "tag": "login_fail_details"
            },
            "event_category": {
                "tag": "logins"
            },
            "involve_non_team_member": false,
            "origin": {
                "access_method": {
                    "end_user": {
                        "session_id": "dbwsid:287237",
                        "tag": "web"
                    },
                    "tag": "end_user"
                },
                "geo_location": {
                    "city": "Paris",
                    "country": "FR",
                    "region": "Ile-de-France"
                }
            },
            "timestamp": "2026-12-01T10:00:00Z"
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
        "action": "login_fail",
        "category": [
            "authentication"
        ],
        "dataset": "dropbox_business.event",
        "kind": "event",
        "module": "dropbox_business",
        "outcome": "failure",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "Failed to sign in",
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "dbid:AAHgR8xsQP48a5DQUGPo",
            "Jane Doe",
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
        "dropbox_business-event"
    ],
    "user": {
        "email": "jane@example.com",
        "full_name": "Jane Doe",
        "id": "dbid:AAHgR8xsQP48a5DQUGPo"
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
| dropbox_business.event.actor.tag | Type of the actor, such as user, admin, app or reseller. | keyword |
| dropbox_business.event.actor.user.tag | Type of the user account, such as team_member or non_team_member. | keyword |
| dropbox_business.event.actor.user.team_member_id | Identifier of the actor in the team. | keyword |
| dropbox_business.event.assets | Files and folders concerned by the event. | flattened |
| dropbox_business.event.context | Context of the event: the team, or the member on whose behalf the action was made. | flattened |
| dropbox_business.event.details | Details of the event, which depend on its type. | flattened |
| dropbox_business.event.event_category.tag | Category of the event, such as logins or sharing. | keyword |
| dropbox_business.event.involve_non_team_member | True if a person outside the team takes part in the event. | boolean |
| dropbox_business.event.origin.access_method.end_user.session_id | Identifier of the session. | keyword |
| dropbox_business.event.origin.access_method.end_user.tag | Type of the session, such as web, desktop or mobile. | keyword |
| dropbox_business.event.origin.access_method.tag | How the actor reached Dropbox, such as end_user, api or admin_console. | keyword |
| dropbox_business.event.origin.geo_location.city | City that Dropbox deduces from the address. | keyword |
| dropbox_business.event.origin.geo_location.country | Country code that Dropbox deduces from the address. | keyword |
| dropbox_business.event.origin.geo_location.region | Region that Dropbox deduces from the address. | keyword |
| dropbox_business.event.timestamp | Time of the event. | date |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

