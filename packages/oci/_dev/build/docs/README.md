# Oracle Cloud Infrastructure Audit Integration

The Oracle Cloud Infrastructure (OCI) Audit integration collects every OCI control plane API call (who did what, from
where, on which resource and with which result) from the OCI Audit service. A Connector Hub sends the `_Audit` log group to an OCI
Stream, which Elastic Agent reads through the Kafka-compatible API, so no custom code or function is needed.

## What you can do with it

- Audit every Oracle Cloud API call: who, from where, on which resource.
- Detect IAM policy changes and resource deletions.
- Investigate failed API calls and unusual user agents.

## Data streams

- **`audit`**: OCI audit events (CloudEvents envelope written by the Connector Hub).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Create a **Stream** (Analytics & AI > Messaging > Streaming) and note its stream pool OCID and Kafka endpoint.
2. Create a **Connector** (Observability & Management > Connector Hub) with source **Logging**, log group `_Audit` (include subcompartments) and target the stream.
3. Create a user (or use an existing one) in a group allowed to `use stream-pull` on the stream pool, and generate an **auth token**.
4. In the integration, set the bootstrap server, the stream name as topic, username `<tenancy>/<user>/<stream pool OCID>` and the auth token as password.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Oracle Cloud Infrastructure Audit** and select it.
3. Click **Add Oracle Cloud Infrastructure Audit**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

OCI audit events (CloudEvents envelope written by the Connector Hub).

{{event "audit"}}

{{fields "audit"}}
