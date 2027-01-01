# Oracle NetSuite Integration

The Oracle NetSuite integration collects the **login audit trail** and the **system notes** (who changed which field of which record, with the old and the new value) of a [NetSuite](https://www.netsuite.com) account, with SuiteQL queries on the SuiteTalk REST API.

## What you can do with it

- Find many failed sign-ins on one account, or sign-ins from a new address.
- Alert when the bank account of a vendor changes.
- See who gave a role or an access right, and when.

## Data streams

- **`login`**: Sign-ins to NetSuite, successful or not, by the web pages and by the APIs.
- **`change`**: Changes of the fields of the records, with the old and the new value.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In **Setup > Company > Enable Features > SuiteCloud**, turn on **REST Web Services** and **Token-Based Authentication**.
2. Create a role with the permissions **REST Web Services**, **Log in using Access Tokens**, **SuiteAnalytics Workbook**, **View Login Audit Trail**, and the permission to see the system notes. Give this role to a user for the integration.
3. In **Setup > Integration > Manage Integrations**, create an integration record with **Token-Based Authentication** and copy the consumer key and secret.
4. In **Setup > Users/Roles > Access Tokens**, create a token for this user, role and integration, and copy its ID and secret.
5. In **Home > Set Preferences** of the integration user, read the **Time Zone** and enter it in the integration: NetSuite gives its dates in this time zone.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Oracle NetSuite** and select it.
3. Click **Add Oracle NetSuite**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401` or `INVALID_LOGIN`: check the four keys, the account ID and the role of the token. The login audit trail of NetSuite gives the exact reason.
- `403` or `Record 'LoginAudit' was not found`: the role does not have the permission to see this data.
- The times are wrong by some hours: the time zone of the integration is not the one of the user.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Login audit trail

Sign-ins to NetSuite, successful or not, by the web pages and by the APIs.

{{event "login"}}

{{fields "login"}}

### System notes

Changes of the fields of the records, with the old and the new value.

{{event "change"}}

{{fields "change"}}
