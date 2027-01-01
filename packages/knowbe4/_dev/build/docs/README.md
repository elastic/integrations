# KnowBe4 Integration

The KnowBe4 integration collects two snapshots from the [KnowBe4 Reporting API](https://developer.knowbe4.com/rest/reporting):

- **Phishing security tests**: each campaign with delivered, opened, clicked, data-entered and reported counts and the phish-prone percentage.
- **Users**: each user with phish-prone percentage and **current risk score**.

With user risk scores in Elastic, analysts can raise the priority of alerts that involve high-risk users, and security awareness
teams can follow click and report rates next to real phishing detections.

## What you can do with it

- Raise the priority of alerts involving high-risk users.
- Follow phishing test click and report rates over time.
- Combine awareness results with real phishing detections.

## Data streams

- **`phishing_test`**: Snapshot of phishing security tests and their results.
- **`user`**: Snapshot of users with their phish-prone percentage and current risk score.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the KnowBe4 console go to **Account Settings > Account Integrations > API** and enable the **Reporting API**.
2. Copy the Reporting API key and select the API URL of your region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **KnowBe4** and select it.
3. Click **Add KnowBe4**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Phishing security tests

Snapshot of phishing security tests and their results.

{{event "phishing_test"}}

{{fields "phishing_test"}}

### Users

Snapshot of users with their phish-prone percentage and current risk score.

{{event "user"}}

{{fields "user"}}
