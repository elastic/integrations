# Hoxhunt Integration

The Hoxhunt integration collects **incidents** from Hoxhunt Respond through the
[Hoxhunt external GraphQL API](https://app.hoxhunt.com/docs/graphql-external/). An incident groups the suspicious emails that
employees reported with the Hoxhunt button: number of reports, escalation, SOC classification and state. User-reported phishing
is often the first signal of a campaign; with incidents in Elastic you can pivot from a reported email to the clicks, sign-ins and
endpoint activity that followed. A valid Incident Orchestration (Respond) license is required.

## What you can do with it

- Bring user-reported phishing incidents into the SOC queue.
- Pivot from a reported campaign to clicks, sign-ins and endpoint activity.
- Follow escalations and SOC classifications over time.

## Data streams

- **`incident`**: Hoxhunt Respond incidents (created or updated).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to [admin.hoxhunt.com](https://admin.hoxhunt.com) with the **Admin** or **Role Management Admin** role.
2. Go to **Account settings > Access tokens**, click **Create a new token** and copy it (it is shown once).
3. Tokens belong to the admin who created them: if that admin is removed, create a new token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Hoxhunt** and select it.
3. Click **Add Hoxhunt**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Incidents

Hoxhunt Respond incidents (created or updated).

{{event "incident"}}

{{fields "incident"}}
