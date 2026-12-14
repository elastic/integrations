# CircleCI Integration

The CircleCI integration collects the organization **audit log** that
[CircleCI audit log streaming](https://circleci.com/docs/guides/security/audit-logs/) writes to your Amazon S3 bucket: context and secret
access, API token creation, project and organization settings changes, permission changes, and workflow and job runs. CI/CD platforms
hold deployment credentials for production; context secret access and new API tokens are classic supply-chain attack signals that
belong in the SIEM, next to the cloud activity that the pipelines perform.

## What you can do with it

- Alert on context secret access and new API tokens.
- Audit project and organization setting changes.
- Correlate pipeline runs with production cloud activity.

## Data streams

- **`audit`**: CircleCI organization audit events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

CircleCI audit log streaming to Amazon S3 (Scale plan), JSON events written one per line.

## Setup

1. Create an S3 bucket and, recommended, an SQS queue receiving the bucket's `s3:ObjectCreated:*` notifications.
2. In CircleCI go to **Organization Settings > Security > Audit Logs > Streaming audit logs**, select **Amazon S3** and configure the
   IAM role (OIDC provider `https://oidc.circleci.com/org/<org-id>`) and the bucket.
3. In this integration set the SQS queue URL (or the bucket ARN) and AWS credentials with read access.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **CircleCI** and select it.
3. Click **Add CircleCI**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

CircleCI organization audit events.

{{event "audit"}}

{{fields "audit"}}
