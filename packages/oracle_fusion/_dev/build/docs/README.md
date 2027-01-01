# Oracle Fusion Cloud Applications Integration

The Oracle Fusion Cloud Applications integration collects the **audit history** of ERP, HCM and SCM: who gave a role, who created, changed or deleted a record, with the old and the new values. It uses the [audit report API](https://docs.oracle.com/en/cloud/saas/applications-common/25d/farca/api-audit-report.html).

## What you can do with it

- Alert when somebody receives a powerful role.
- Follow the changes on supplier bank accounts, payroll and personal data, with the old and the new values.
- Find a user who changes or deletes many records in a short time.

## Data streams

- **`audit`**: Changes of the roles, the security policies and the records of the business objects.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In **Setup and Maintenance > Manage Audit Policies**, select the products, objects and attributes to audit. For the roles and the security policies, turn on the audit of **Oracle Platform Security Services**.
2. Create an integration user, with a role that has the privilege to view the audit history (`FND_VIEW_AUDIT_HISTORY_PRIV`).
3. Fill in the URL, the user and the password.
4. Select one product. To collect several products, add the integration once for each one.

The records are read 5 minutes after they are written, because some come late.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Oracle Fusion Cloud Applications** and select it.
3. Click **Add Oracle Fusion Cloud Applications**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401`: the user or the password is wrong, or the password has expired.
- `403`: the user does not have the privilege to view the audit history.
- `status: FAIL` in the error: the product or the business object type is wrong.
- No document: check that the audit is on for this product, and try with a business object type.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit history

Changes of the roles, the security policies and the records of the business objects.

{{event "audit"}}

{{fields "audit"}}
