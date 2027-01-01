# Dolibarr Integration

The Dolibarr integration collects the **automatic events** that [Dolibarr ERP/CRM](https://www.dolibarr.org) writes in its Agenda module when somebody creates, changes, validates or deletes a user, a third party, a bank account, an invoice or an order.

## What you can do with it

- Alert when the bank account of a supplier is created or changed.
- Find who created or deleted a user account.
- Follow the changes on third parties, invoices and orders.

## Data streams

- **`event`**: Creations, changes, validations and deletions of Dolibarr objects.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In **Home > Setup > Modules**, turn on the **Events/Agenda** and **API/Web services (REST)** modules.
2. In the setup of the Events/Agenda module, open the tab of the automatic events and select the actions to record.
3. Create a user for the integration. Give it the rights to read the events of all users and to see all third parties. Without these rights Dolibarr returns only a part of the events.
4. Generate the API key in the card of this user.
5. Fill in the URL of Dolibarr and the key.

Meetings, calls and notes that users add to the agenda are not collected.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Dolibarr** and select it.
3. Click **Add Dolibarr**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401`: the key is wrong, or the user is disabled.
- `403`: the user cannot read the events.
- Events are missing: check the rights of the user, and the actions selected in the setup of the Events/Agenda module.
- Sign-ins are not in the API of Dolibarr. They are in its log file and in **Admin tools > Audit**.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Events

Creations, changes, validations and deletions of Dolibarr objects.

{{event "event"}}

{{fields "event"}}
