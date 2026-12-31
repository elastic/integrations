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

{{fields "audit_events_v3"}}

{{event "audit_events_v3"}}

## Legacy Events API (deprecated)

The legacy option collects from the legacy 1Password Events API into three data streams, one per event type. It is deprecated and will be removed in a future release; it continues to be supported until June 30, 2027. Use [Events API v3](#events-api-v3) instead.

### Sign-in Attempts

Use the 1Password Events API to retrieve information about sign-in attempts. Events include the name and IP address of the user who attempted to sign in to the account, when the attempt was made, and – for failed attempts – the cause of the failure.

*Exported fields*

{{fields "signin_attempts"}}

{{event "signin_attempts"}}

### Item Usages

This uses the 1Password Events API to retrieve information about items in shared vaults that have been modified, accessed, or used. Events include the name and IP address of the user who accessed the item, when it was accessed, and the vault where the item is stored.

*Exported fields*

{{fields "item_usages"}}

{{event "item_usages"}}


### Audit Events

This uses the 1Password Events API to retrieve information about audit events. Events includes information about actions performed by team members such as account updates, access and invitations, device authorization, changes to vault permissions, and more. 

*Exported fields*

{{fields "audit_events"}}

{{event "audit_events"}}
