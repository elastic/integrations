# Salesforce Marketing Cloud Integration

The Salesforce Marketing Cloud integration collects the **Audit Trail** of Marketing Cloud Engagement: the [security events](https://developer.salesforce.com/docs/atlas.en-us.noversion.mc-apis.meta/mc-apis/getSecurityEvents.htm), such as sign-ins, and the [audit events](https://developer.salesforce.com/docs/atlas.en-us.noversion.mc-apis.meta/mc-apis/getAuditEvents.htm), such as changes to users and data extensions. The Salesforce integration covers the CRM, which is another platform with another API.

## What you can do with it

- Detect failed sign-ins to the marketing platform.
- Find who changed or deleted a data extension that holds customer data.
- Keep the Audit Trail beyond the retention of Marketing Cloud.

## Data streams

- **`security`**: Sign-ins, sign-outs and other security events.
- **`audit`**: Changes to the objects of the account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Marketing Cloud open **Setup > Security > Security Settings** and enable **Audit Trail** data collection.
2. Open **Setup > Apps > Installed Packages**, create a package and add an **API Integration** component of type **Server-to-Server**.
3. Give it the **Audit Logging** access and the scope **Data > Tracking Events > Read**.
4. Copy the client ID, the client secret, the REST base URI and the authentication base URI.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Salesforce Marketing Cloud** and select it.
3. Click **Add Salesforce Marketing Cloud**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Security events

Sign-ins, sign-outs and other security events.

{{event "security"}}

{{fields "security"}}

### Audit events

Changes to the objects of the account.

{{event "audit"}}

{{fields "audit"}}
