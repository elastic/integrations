# Alibaba Cloud ActionTrail Integration

The Alibaba Cloud ActionTrail integration collects API calls and console sign-ins across your Alibaba Cloud accounts.
ActionTrail delivers the trail to a Simple Log Service (SLS) Logstore, and Elastic Agent consumes it through the
[Kafka-compatible SLS endpoint](https://www.alibabacloud.com/help/en/sls/user-guide/use-kafka-protocol-to-consume-logs).

## What you can do with it

- Audit Alibaba Cloud API calls and console sign-ins across accounts.
- Detect RAM policy changes and permission errors.
- Investigate resource deletions by user, access key and source IP.

## Data streams

- **`actiontrail`**: ActionTrail API calls and console sign-ins.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In ActionTrail create a trail (all regions, read and write events) delivered to an SLS project and Logstore.
2. Create a RAM user with the `AliyunLogReadOnlyAccess` policy (or a policy limited to that Logstore) and an AccessKey pair.
3. In the integration set the endpoint `<project>.<region>.log.aliyuncs.com:10012`, topic = Logstore name, username = project name,
   password = `<AccessKey ID>#<AccessKey Secret>`. TLS is enabled by default.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Alibaba Cloud ActionTrail** and select it.
3. Click **Add Alibaba Cloud ActionTrail**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### ActionTrail events

ActionTrail API calls and console sign-ins.

{{event "actiontrail"}}

{{fields "actiontrail"}}
