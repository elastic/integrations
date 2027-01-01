# MailRisk Integration

The MailRisk integration collects the **events of emails reported by users** to MailRisk by [Secure Practice](https://securepractice.co/): reports, content received, risk changes and feedback requests, with the risk assessment, links and attachments of each email.

## What you can do with it

- See which emails users report, and how MailRisk rates them.
- Alert when the risk of a reported email changes to phishing or malware.
- Search the links and attachment hashes of reported emails in your other data.

## Data streams

- **`event`**: Events of the emails reported to MailRisk, for example `email_reported`, `contents_received`, `risk_changed` and `feedback_requested`.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Secure Practice admin portal open [Settings > Security](https://manage.securepractice.co/settings/security).
2. Generate an API key pair for Elastic.
3. Fill in the API key and the API secret.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **MailRisk** and select it.
3. Click **Add MailRisk**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Events hold the headers, links and attachment names of real emails. Limit who can read the data stream.
- An error `401` means that the key or the secret is wrong.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Email events

Events of the emails reported to MailRisk, for example `email_reported`, `contents_received`, `risk_changed` and `feedback_requested`.

{{event "event"}}

{{fields "event"}}
