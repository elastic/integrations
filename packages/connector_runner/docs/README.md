# Connector runner

Kibana creates and manages one of these integrations for each agent-based connector: a connector whose requests run on Elastic Agent, so it can reach systems in networks that only allow outbound connections. Don't add or edit it by hand.

The integration runs the `http_action` input, which collects no data. Kibana signs and sends the request the connector built, without credentials, as a Fleet action. Elastic Agent verifies the signature. The input then checks that the request goes to the scheme and host of the configured API URL, adds the credentials stored in this integration (bearer token or basic auth, kept as Fleet secrets), and returns the response in the action result.

Requires an Elastic Agent version that has the `http_action` input.
