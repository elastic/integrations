# Odoo Integration

The Odoo integration collects the **user sessions** (who is connected, from which address and device) and the **record changes** that Odoo writes in the history of its documents, from the [External JSON-2 API](https://www.odoo.com/documentation/19.0/developer/reference/external_api.html).

## What you can do with it

- Alert when the bank account of a supplier changes.
- Find one account in use from two countries at the same time.
- See who changed a contact, an order or an invoice, and when.

## Data streams

- **`session`**: Sessions of the users: a first event at the sign-in, then new events while the session is in use.
- **`change`**: Creations and changes of records, such as contacts, bank accounts and orders, without the text of the messages.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Odoo create a user for the integration and give it the **Settings** administration right, which is needed to read the sessions of all users.
2. Sign in as this user, open **My Profile > Account Security** and select **New API Key**. Odoo limits the life of a key: plan its renewal.
3. Fill in the URL of the server and the key. Add the name of the database if the server hosts several ones.

The text of messages and comments is not collected.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Odoo** and select it.
3. Click **Add Odoo**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401` or `Invalid apikey`: the key is wrong or has expired.
- `403`: the user does not have the **Settings** right, or the plan does not include the external API.
- `404`: the server is older than Odoo 19, or the database name is missing.
- Odoo writes failed sign-ins to its server log only. The API does not give them.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### User sessions

Sessions of the users: a first event at the sign-in, then new events while the session is in use.

{{event "session"}}

{{fields "session"}}

### Record changes

Creations and changes of records, such as contacts, bank accounts and orders, without the text of the messages.

{{event "change"}}

{{fields "change"}}
