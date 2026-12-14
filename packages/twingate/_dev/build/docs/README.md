# Twingate Integration

The Twingate integration collects the logs that [Twingate syncs to Amazon S3](https://www.twingate.com/docs/syncing-data-to-s3)
every 5 minutes, in JSON:

- **Network access events** (`network_access`): which user and device reached which private resource, through which connector and relay,
  with client IP, resource address and port, bytes sent and received.
- **Audit logs** (`audit_log`): administrative changes to resources, groups, policies, API keys and service accounts.
- **DNS filtering logs** (`dns_filtering`): queries blocked or allowed by Twingate DNS filtering, with the reasons.

Zero-trust access logs answer the key question of most investigations — who accessed what, from where — and the audit log shows who
changed access.

## What you can do with it

- Answer who accessed which private resource, from where.
- Audit changes to access policies, API keys and service accounts.
- Investigate DNS filtering blocks per user and device.

## Data streams

- **`log`**: Twingate network access events, audit logs and DNS filtering logs.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Twingate S3 sync (Settings > Reports > Sync to S3 Bucket), JSON objects written one per line.

## Setup

1. Create an S3 bucket and, recommended, an SQS queue that receives the bucket's `s3:ObjectCreated:*` notifications.
2. In the Twingate Admin Console go to **Settings > Reports > Sync to S3 Bucket**, configure the bucket (OIDC role or access key) and
   select the event streams (audit logs, network events, DNS filtering).
3. In this integration set the SQS queue URL (or the bucket ARN to poll the bucket) and AWS credentials with read access.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Twingate** and select it.
3. Click **Add Twingate**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

Twingate network access events, audit logs and DNS filtering logs.

{{event "log"}}

{{fields "log"}}
