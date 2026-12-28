# ERPNext Integration

The ERPNext integration collects the audit trail of an [ERPNext](https://github.com/frappe/erpnext) site through the [REST API of the Frappe Framework](https://docs.frappe.io/framework/user/en/api/rest): **sign-ins**, **document changes** and **exports, prints and downloads**. The three logs belong to the framework, so the integration also works with other Frappe applications, such as Frappe HR.

## What you can do with it

- Detect password guessing, unexpected impersonations and sign-ins from new addresses.
- Follow changes to suppliers, bank accounts, payments, users and roles, with the old and the new values.
- Find who exported, printed or downloaded large amounts of business data.

## Data streams

- **`activity`**: Sign-ins, sign-outs, failed sign-ins and impersonations.
- **`version`**: Changes of the documents that have Track Changes turned on, with the old and the new values.
- **`access`**: Exports, prints, file downloads and backups: who took data out of the site.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

The integration reads the `Activity Log`, `Version` and `Access Log` document types, which have the same fields in Frappe Framework 15 and 16. The collection was checked against an ERPNext 15 server. Frappe Cloud and self-hosted sites use the same API.

## Setup

### Create a read-only user in ERPNext

1. Open **Role List** and create a role, for example `Audit Reader`, without desk access.
2. Open **Role Permission Manager** and give this role the **Read** permission, at level 0, on the document types `Activity Log`, `Version` and `Access Log`. By default only a System Manager can read them.
3. Create a user with this role only.
4. In the form of this user open **Settings > API Access** and choose **Generate Keys**. Copy the API secret, it is shown once.

### Choose what ERPNext records

- Document changes are written only for the document types that have **Track Changes** turned on. Check it for the ones that matter, such as Supplier, Bank Account, Payment Entry and User.
- **Log Settings** sets how many days ERPNext keeps its logs. The default for the Activity Log is 90 days. Keep that period longer than the longest stop of the Elastic Agent.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **ERPNext** and select it.
3. Click **Add ERPNext**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401`: the API key or the API secret is wrong, or the user is disabled.
- `403`: the role of the user cannot read the document type. Check the Role Permission Manager.
- The times of ERPNext have no offset. The integration reads the time zone of the site at each run and converts them. If the time zone of the site was changed, the entries written before the change are converted with the new one.
- The first run reads up to 12 hours more than the **Initial Interval**, because the time zone of the site can be behind UTC.
- Document changes hold the old and the new values of the fields, so they can hold business or personal data. ERPNext masks passwords. The content of printed pages is not collected.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Activity log

Sign-ins, sign-outs, failed sign-ins and impersonations.

{{event "activity"}}

{{fields "activity"}}

### Document changes

Changes of the documents that have Track Changes turned on, with the old and the new values.

{{event "version"}}

{{fields "version"}}

### Access log

Exports, prints, file downloads and backups: who took data out of the site.

{{event "access"}}

{{fields "access"}}
