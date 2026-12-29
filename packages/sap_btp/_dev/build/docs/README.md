# SAP BTP Integration

The SAP BTP integration collects the **audit logs** of a subaccount of SAP Business Technology Platform, in the Cloud Foundry environment, with the [Audit Log Retrieval API](https://help.sap.com/docs/btp/sap-business-technology-platform/audit-log-retrieval-api-usage-for-subaccounts-in-cloud-foundry-environment):

- **Security events**: sign-ins and refused access.
- **Configuration changes**: for example role collections given to users, and identity providers.
- **Data access and data modification**: who read or changed personal data in the applications that log it.

It does not collect the Security Audit Log of ABAP systems, such as SAP S/4HANA.

## What you can do with it

- Alert when an administrator role collection is given to a user.
- Find repeated refused sign-ins across subaccounts.
- Follow new, changed and deleted identity providers.

## Data streams

- **`audit`**: Audit logs of the subaccount.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

The Audit Log Retrieval API version 2 for subaccounts in the Cloud Foundry environment.

## Setup

1. In your Cloud Foundry space create an instance of the `auditlog-management` service with the `default` plan: `cf create-service auditlog-management default elastic-auditlog`.
2. Create a service key: `cf create-service-key elastic-auditlog elastic-key`.
3. Show it with `cf service-key elastic-auditlog elastic-key` and fill in **Audit Log URL** (`url`), **Token URL** (`uaa.url`), **Client ID** (`uaa.clientid`) and **Client Secret** (`uaa.clientsecret`).
4. Add one integration policy per subaccount.

SAP recommends to create a new service key at least every 90 days. Service keys with an X.509 certificate instead of a client secret are not supported yet.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **SAP BTP** and select it.
3. Click **Add SAP BTP**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- SAP BTP gives audit logs some minutes late. If records are missing, raise **Collection Delay**.
- SAP keeps audit logs for 90 days by default. A longer initial interval does not return more.
- Each collection is itself recorded by SAP BTP, as a sign-in and a data access event of the client of the service key.
- An error `403` means that the service key does not belong to an `auditlog-management` instance.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit logs

Audit logs of the subaccount.

{{event "audit"}}

{{fields "audit"}}
