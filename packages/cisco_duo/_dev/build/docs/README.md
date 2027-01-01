# Cisco Duo

The Cisco Duo integration collects and parses data from the [Cisco Duo Admin APIs](https://duo.com/docs/adminapi). The Duo Admin API provides programmatic access to the administrative functionality of Duo Security's two-factor authentication platform.

## Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

## Compatibility

This module has been tested against Cisco Duo `Core Authentication Service: D224.13` and `Admin Panel: D224.18`

## Requirements

In order to ingest data from the Cisco Duo Admin API you must:
- Have a the Cisco Duo administrator account with **Owner** role [Sign up](https://signup.duo.com/)
- Sign in to [Duo Admin Panel](https://admin.duosecurity.com/login)
- Go through following tabs **Application > Protect an Application > Admin API > Protect**
- Now you will find your **Hostname**, **Integration key** and **Secret key** which will be required while configuring the integration package.
- For this integration you will require **Grant read information** and **Grant read log** permissions.
- The Users data stream also requires the **Grant resource - Read** permission.
- Make sure you have whitelisted your IP Address.

More details for each step can be found at [First steps](https://duo.com/docs/adminapi#first-steps).

## Data streams

The Cisco Duo integration collects logs for the following types of events.

- [**Activity Logs**](https://duo.com/docs/adminapi#activity-logs)
- [**Administrator Logs**](https://duo.com/docs/adminapi#administrator-logs)
- [**Authentication Logs**](https://duo.com/docs/adminapi#authentication-logs)
- [**Offline Enrollment Logs**](https://duo.com/docs/adminapi#offline-enrollment-logs)
- [**Summary**](https://duo.com/docs/adminapi#retrieve-summary)
- [**Telephony Logs**](https://duo.com/docs/adminapi#telephony-logs)
- [**Telephony Logs (v1)**](https://duo.com/docs/adminapi#telephony-logs-(legacy-v1)) - **DEPRECATED**, use Telephony Logs instead
- [**Trust Monitor**](https://duo.com/docs/adminapi#trust-monitor) - **DEPRECATED**, Cisco is retiring Duo Trust Monitor (endpoint end-of-support January 31, 2027)
- [**Users**](https://duo.com/docs/adminapi#retrieve-users)

## V2 Handlers

Cisco Duo has implemented v2 handlers for some endpoints. In these cases, the API v1 handler remains supported, but will be limited or deprecated in the future.

From data streams listed above, v2 handlers are supported for Activity, Authentication and Telephony Logs at the moment. It is recommended to migrate data streams to the v2 endpoints when they become available.

The **Telephony (v1)** data stream, which collects Telephony logs from the v1 API endpoint, is **DEPRECATED** and will be removed in a future release. Deactivate it and instead enable **Telephony v2** in the **Collect Cisco Duo logs via API v2** input.

The **Trust Monitor** data stream is **DEPRECATED**. Cisco is retiring Duo Trust Monitor, and the [Trust Monitor API endpoint](https://duo.com/docs/trust-monitor) reaches end-of-support on January 31, 2027, after which it will stop returning data. Deactivate this data stream.

## Configuration

The following considerations should be taken into account when configuring the integration.

- Interval has to be greater or equal than `1m`.
- The Duo Admin API retrieves records from the last 180 days up to as recently as two minutes before the API request. Consider this when configuring the `Initial interval` parameter for the v2 API endpoints, as it doesn't support `d` as a suffix, its maximum value is `4320h` which corresponds to that 180 days.
- For v2 API endpoints, a new parameter `limit` has been added to control the number of records per response. Default value is 100 and can be incresead until 1000.
- Larger values of interval might cause delay in data ingestion.

## Transforms

This integration installs an [Elastic latest transform](https://www.elastic.co/docs/explore-analyze/transforms/transform-overview#latest-transform-overview) for the Users data stream to maintain a current view of each user. For more details, see [Transform setup and requirements](https://www.elastic.co/docs/explore-analyze/transforms/transform-setup).

The transform writes only the most recent record per user to a destination index, accessible via the `logs-cisco_duo_latest.user` alias.

| Source index | Destination index | Alias |
|---|---|---|
| `logs-cisco_duo.user-*` | `logs-cisco_duo_latest.dest_user-1` | `logs-cisco_duo_latest.user` |

The transform requires the built-in `transform_admin` role or equivalent privileges. See [Elastic documentation](https://www.elastic.co/docs/explore-analyze/transforms/transform-setup#transform-privileges) for details.

## Logs

### Activity

This is the `activity` dataset.

{{event "activity"}}

{{fields "activity"}}

### Administrator

This is the `admin` dataset.

{{event "admin"}}

{{fields "admin"}}

### Authentication

This is the `auth` dataset.

{{event "auth"}}

{{fields "auth"}}

### Offline Enrollment

This is the `offline_enrollment` dataset.

{{event "offline_enrollment"}}

{{fields "offline_enrollment"}}

### Summary

This is the `summary` dataset.

{{event "summary"}}

{{fields "summary"}}

### **DEPRECATED:** Telephony

This is the `telephony` dataset. It is deprecated in favour of the `telephony_v2` dataset below.

{{event "telephony"}}

{{fields "telephony"}}

### Telephony v2

This is the `telephony_v2` dataset.

{{event "telephony_v2"}}

{{fields "telephony_v2"}}

### **DEPRECATED:** Trust Monitor

This is the `trust_monitor` dataset. It is deprecated because Cisco is retiring Duo Trust Monitor; the Trust Monitor API endpoint reaches end-of-support on January 31, 2027. Deactivate this data stream.

{{event "trust_monitor"}}

{{fields "trust_monitor"}}

### User

This is the `user` dataset.

{{event "user"}}

{{fields "user"}}
