# KnowBe4 Defend Integration

The KnowBe4 Defend integration collects **email threat events** from KnowBe4 Defend (formerly Egress Defend): suspicious and dangerous inbound emails, clicks on their links, replies and forwards, and emails reported as phishing. It uses the [Defend API](https://support.knowbe4.com/hc/en-us/articles/54191479049235-Defend-API-Guide). It is about inbound email protection; phishing simulations and security awareness training are other KnowBe4 products.

## What you can do with it

- Alert when a user clicks a link in a dangerous email.
- Correlate a phishing email with endpoint and sign-in activity of its recipients.
- Follow the emails that users report as phishing.

## Data streams

- **`email_event`**: Email threat events: `EmailReceived`, `EmailLinkClicked`, `EmailResponse` and `PhishReported`.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Ask KnowBe4 support for a Defend API key. A global administrator of the Defend console should own it.
2. Choose the API URL of your region.
3. Fill in the primary domain of your organization and the API key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **KnowBe4 Defend** and select it.
3. Click **Add KnowBe4 Defend**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- The Defend API allows 200 calls per hour and per IP address. Keep an interval of 10 minutes or more.
- A `400` error usually means that the primary domain is wrong.
- KnowBe4 removes the subject, links and attachments 40 days after an email was received: a long initial interval returns events without them.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Email events

Email threat events: `EmailReceived`, `EmailLinkClicked`, `EmailResponse` and `PhishReported`.

{{event "email_event"}}

{{fields "email_event"}}
