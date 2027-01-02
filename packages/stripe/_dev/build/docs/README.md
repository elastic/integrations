# Stripe Integration

The Stripe integration collects the **events** of a Stripe account: fraud warnings, reviews, disputes, failed payments, payouts and changes to the account, from the [Stripe API](https://docs.stripe.com/api/events).

## What you can do with it

- Get an alert when Stripe Radar warns about fraud, opens a review, or when a payment is disputed.
- Detect changes to the payout bank account, a common goal of account takeover.
- Watch for bursts of failed charges, typical of card testing.

## Data streams

- **`event`**: Events of the Stripe account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Stripe keeps the events for 30 days. Stripe shows an event as it was at the time of the event, in the API version of the account at that time.

## Setup

1. In the Stripe Dashboard open **Developers > API keys** and create a [restricted key](https://docs.stripe.com/keys/restricted-api-keys).
2. Give it only the permission to read events (`event_read`). Do not use a secret key: it can move money.
3. Choose the events to collect. The list by default covers fraud, disputes, payouts and changes to the account.

The content of an event can hold personal data of your customers, such as a name, an email address or a postal address. Collect only the events you need.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Stripe** and select it.
3. Click **Add Stripe**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401`: the key is wrong or was revoked. `403`: the key does not have the permission to read events.
- `429`: too many requests. Use a longer interval.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Events

Events of the Stripe account.

{{event "event"}}

{{fields "event"}}
