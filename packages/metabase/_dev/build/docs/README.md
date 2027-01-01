# Metabase Integration

The Metabase integration collects the usage logs of [Metabase](https://www.metabase.com/), to know who changed what, and who read which data:

- **Activity**: changes to users, groups, databases, settings, dashboards and questions, and refused permissions.
- **Views**: who opened which dashboard, question or table.
- **Queries**: who ran which query on which database, with the number of rows, the duration and the error.

Metabase has no API for its logs. This integration reads the [usage analytics](https://www.metabase.com/docs/latest/monitor/usage-analytics-reference) views of the Metabase application database through the Metabase API.

## What you can do with it

- Find who exported or queried sensitive tables, and how many rows.
- Alert on new administrators, API keys, public links and deleted databases.
- Follow refused permissions and access from unusual addresses.

## Data streams

- **`activity`**: Changes made in Metabase and refused permissions.
- **`view`**: Dashboards, questions and tables opened by users.
- **`query`**: Queries run by users, dashboards, subscriptions and embedded pages.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Self-hosted Metabase with a PostgreSQL, MySQL or MariaDB application database. Metabase only records activity and views on the **Pro and Enterprise** plans. Metabase Cloud is not supported, because it does not give access to its application database.

## Setup

1. On the database server create a read-only user that can only read the views `v_audit_log`, `v_view_log`, `v_query_log` and `v_users` of the Metabase application database. On MySQL and MariaDB these views run with the rights of the user who reads them, so the user also needs to read the tables `audit_log`, `view_log`, `query_execution`, `query` and `core_user`.
2. In Metabase go to **Admin settings > Databases** and add the application database with this user. Note the number at the end of its URL: it is the **Database ID**.
3. Create a group for Elastic. In **Admin settings > Permissions** let only this group and the administrators use this database, and let the group create native queries on it.
4. In **Admin settings > Settings > Authentication > API keys** create an API key for this group.
5. To collect IP addresses and user agents, turn on **Collect user data to display in usage analytics** in the general settings of Metabase.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Metabase** and select it.
3. Click **Add Metabase**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Everyone who can query the application database in Metabase can read its data. Never connect it with the user that Metabase itself uses, and check the permissions of the **All Users** group.
- The queries of this integration are recorded by Metabase too, and are collected with the others: a few events at each interval, with the user of the API key.
- Query texts can hold personal data. Limit who can read the data stream.
- Events arrive with a delay of at least one minute, so that no late row is missed.
- An error `query_failed` gives the message of the database, for example when a view cannot be read.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Activity logs

Changes made in Metabase and refused permissions.

{{event "activity"}}

{{fields "activity"}}

### View logs

Dashboards, questions and tables opened by users.

{{event "view"}}

{{fields "view"}}

### Query logs

Queries run by users, dashboards, subscriptions and embedded pages.

{{event "query"}}

{{fields "query"}}
