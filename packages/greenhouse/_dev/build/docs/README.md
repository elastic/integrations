# Greenhouse Integration

The Greenhouse integration allows you to collect audit logs from [Greenhouse](https://www.greenhouse.io/), a popular Applicant Tracking System (ATS). Audit logs provide a record of important events from the previous 30 days, tracking who accessed or edited information in Greenhouse Recruiting.

## Data Streams

This integration collects the following data:

- **Audit Logs**: Records of events including data changes, user actions, and API access.

## Requirements

- Greenhouse Expert subscription tier with the Audit Log add-on
- Harvest V3 (OAuth) API credentials with audit log permissions
- Optionally, a Site Admin user ID for API authorization (if not configured as a default in your OAuth credentials)

### Compatibility

This integration uses the [Greenhouse Audit Log API](https://developers.greenhouse.io/audit-log.html#introduction) with Harvest V3 OAuth 2.0 Client Credentials authentication.

- **Data retention**: Greenhouse retains audit log data for **30 days** only. Events older than 30 days are no longer available from the API. To maintain a longer history, ensure this integration is collecting data continuously.
- **Rate limits**: The Greenhouse Audit Log API allows 50 general requests per 10 seconds and 3 paginated requests per 30 seconds. The integration handles rate limiting automatically by respecting `HTTP 429` responses and backing off before retrying.

## Setup

### Creating Harvest V3 OAuth Credentials

1. Log in to Greenhouse as a user with Developer permissions
2. Navigate to **Configure > Dev Center > API Credentials**
3. Click **Create new API credentials**
4. Select **Harvest V3 (OAuth)** as the credential type
5. Save the credential and configure the scopes your integration needs (ensure Audit Log access is enabled)
6. Copy the **Client ID** and **Client Secret** - you will need these for the integration

### Finding the Authorizing User ID (Optional)

The OAuth 2.0 Client Credentials flow can use a `user_id` to identify the authorizing user. This user must be a **Site Admin** to access audit log endpoints. If your OAuth credentials are configured with a default authorizing user, this field can be left empty.

To find a user's ID:
1. In Greenhouse, navigate to **Configure > Users**
2. Click on the Site Admin user you want to use for authorization
3. Look at the URL in your browser - it will contain the numeric user ID (for example, `https://app.greenhouse.io/configure/users/12345`)
4. Use this numeric ID in the integration configuration

### Configuration

1. In Kibana, navigate to **Integrations** and search for "Greenhouse"
2. Click **Add Greenhouse**
3. Enter your OAuth credentials:
   - **OAuth Client ID**: The Client ID from your Harvest V3 credentials
   - **OAuth Client Secret**: The Client Secret from your Harvest V3 credentials
4. Configure optional settings:
   - **Authorizing User ID**: The numeric user ID of a Site Admin (optional if your OAuth credentials have a default user configured)
   - **Initial Interval**: How far back to collect logs on first run (default: 24h, maximum: 30d)
   - **Interval**: How often to poll for new events (default: 5m)
   - **Batch Size**: Number of events per API request (100-500, default: 500)
   - **Performer IDs Filter**: Filter by specific user IDs
   - **Event Types Filter**: Filter by event type (data_change_update, data_change_create, data_change_destroy, harvest_access, action)
   - **Enrich rejected application events**: When enabled, look up the rejection reason and rejection notes/comments from the Harvest API and add them to the event (default: disabled)

### Enabling rejection enrichment (optional)

When a candidate or prospect is rejected, Greenhouse records a `Candidate or Prospect rejected` audit event that contains no application ID, rejection reason, or notes. Enabling **Enrich rejected application events** looks these up from the Harvest API and adds them to the event under `greenhouse.audit.event.rejection`.

1. On the same Harvest V3 (OAuth) API credential used for audit log access, grant the following read permissions (under **Configure → Dev Center → API Credentials**):
   - **Rejection details** → *List rejection details* (`harvest:rejection_details:list`)
   - **Rejection reasons** → *Show rejection reason* (`harvest:rejection_reasons:show`)
   - **Notes** → *List notes* (`harvest:notes:list`)
2. Enable the **Enrich rejected application events** setting on the integration.
3. If you use the **Event Types Filter**, make sure it includes both `action` and `data_change_create`. The correlation depends on the `RejectionDetails` events, which are `data_change_create` events.

When enrichment succeeds, `greenhouse.audit.event.rejection` is populated with `application_id`, `reason.id`/`reason.name`/`reason.type`, `notes`, and `rejected_at`. The reason name is also copied to `event.reason`.

If correlation fails (no matching `RejectionDetails` event found, or an ambiguous bulk-reject), the event is still indexed with `greenhouse.audit.event.rejection.error` and the `greenhouse-rejection-enrichment-failed` tag rather than being dropped.

## Logs

### Audit Logs

Audit logs capture the following types of events:

| Event Type | Description |
|------------|-------------|
| `action` | General actions taken in Greenhouse Recruiting |
| `data_change_create` | New data created |
| `data_change_update` | Existing data modified |
| `data_change_destroy` | Data deleted |
| `harvest_access` | Data accessed using Harvest API |

## Troubleshooting

### Authentication Errors

If you receive "Failed to obtain OAuth access token" errors:
1. Verify your Client ID and Client Secret are correct
2. Ensure the OAuth credentials have audit log permissions enabled
3. If using a user ID, check that it is a valid Site Admin user

If you see error documents with a message that starts with `GET /events: Greenhouse rejected the access token`, the audit log API refused the access token (HTTP 401). The integration requests a new token on the next poll, and reports Degraded until it collects events again. If these documents keep appearing, new tokens are rejected too: check that the URL uses HTTPS, and if it does, contact Greenhouse support with the error message.

### 403 Forbidden Errors

If you receive 403 errors:
1. Verify the authorizing user (specified by user_id) is a Site Admin
2. Check that your OAuth credentials have the necessary scopes for audit log access

### No Data Collected

If no events are being collected:
1. Verify your Greenhouse subscription includes the Audit Log add-on
2. Check that there have been events in the last 30 days
3. Review any filter settings that might be excluding events

### Rejected Page Requests

If you see error documents with a message that starts with `GET /events: Greenhouse rejected the request for the next page`, the Greenhouse API refused a request for the next page of results (HTTP 400, for example because the page token expired or was rejected). No events are lost: the integration continues with a new search for the events it has not read yet. For an hour after a rejection it reads further events this way instead of requesting next pages, so you see at most one such document per hour.

If these documents keep appearing, Greenhouse is rejecting every page request. Collection still continues, but each page now needs a new search, and Greenhouse allows only 3 new searches every 30 seconds, so a large backlog takes longer to collect. A shorter **Interval** helps catch up. Contact Greenhouse support with the error message, which includes their response.

If the message also says that a full page of events share the same millisecond, more events than one page holds carry the same timestamp, and Greenhouse rejects the request for the next page of them. The integration cannot get past them without that page, so it tries again on every poll and you see this document on every poll until Greenhouse accepts the request. Raising **Batch Size** (up to 500) helps if it is currently lower and the group fits in one page.

### Rejection Enrichment Errors

If rejection events are tagged with `greenhouse-rejection-enrichment-failed`, check one or more of the following fields for details on what failed:

- `greenhouse.audit.event.rejection.error` — full enrichment failure (e.g. correlation could not be established, or the rejection_details API call failed)
- `greenhouse.audit.event.rejection.reason.error` — the rejection reason lookup (`/v3/rejection_reasons/{id}`) returned a non-200 response
- `greenhouse.audit.event.rejection.notes_error` — the rejection notes batch fetch (`/v3/notes`) returned a non-200 response

Common causes and remedies:
1. Verify the OAuth credential has been granted all three required read permissions: **Rejection details** (*List rejection details*), **Rejection reasons** (*Show rejection reason*), and **Notes** (*List notes*)
2. Check that the authorizing user has permission to view the affected application
3. If the error mentions no matching `RejectionDetails` event was found, the rejection was recorded without a `RejectionDetails` audit event (correlation already looks across every page of a collection window and the following poll). Check the application in Greenhouse directly
4. If the error mentions an ambiguous match, the rejection was likely part of a bulk-reject action. `greenhouse.audit.event.rejection.ambiguous_application_ids` lists the candidates involved for manual follow-up

## Logs reference

### audit

{{fields "audit"}}

{{event "audit"}}
