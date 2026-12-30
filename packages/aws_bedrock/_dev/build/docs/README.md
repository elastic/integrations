# Amazon Bedrock

## Overview

[Amazon Bedrock](https://docs.aws.amazon.com/bedrock/index.html) is a fully managed AWS service that gives access to foundation models from Amazon and other AI companies through a single API.

The Amazon Bedrock integration collects model invocation logs, runtime metrics and guardrail metrics. Elastic Security can use this data for security analytics, including correlation, visualization and incident response. With invocation logging, you can collect the full request and response of every model call, and the metadata of the call.

**IMPORTANT: This integration makes AWS API requests, which AWS charges for. Check [API Requests](https://www.elastic.co/docs/current/integrations/aws#api-requests) for details.**

### Compatibility

This integration is compatible with the Amazon Bedrock `ModelInvocationLog` schema, version 1.0.

## What data does this integration collect?

Data streams:
 - `invocation`: invocation logs, with the model input and output, for every model call in your AWS account.
 - `runtime`: runtime metrics, such as invocation count, latency, token counts and throttled invocations.
 - `guardrails`: guardrail metrics, such as guardrail invocation count, latency, text units used and interventions by policy type.

## What do I need to use this integration?

You need Elasticsearch to store and search your data, and Kibana to view and manage it. You can use Elastic Cloud, which is recommended, or run the Elastic Stack on your own hardware.

You also need:

* **AWS credentials** to connect to your AWS account.
* **AWS permissions** for the user or role that connects, so that it can read the data.

For details, check the [AWS integration documentation](https://docs.elastic.co/integrations/aws#requirements).

## How do I deploy this integration?

### Agent-based deployment

Elastic Agent must be installed. For details, check the Elastic Agent [installation instructions](https://www.elastic.co/docs/reference/fleet/install-elastic-agents). You can install only one Elastic Agent per host.

Elastic Agent collects the data from AWS and sends it to Elastic, where the integration's ingest pipelines process it.

### Elastic Managed deployment

Elastic Managed integrations collect data without an Elastic Agent that you deploy and manage yourself. For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations).

Elastic Managed deployments are only supported in Elastic Serverless and Elastic Cloud. This feature is in beta and is subject to change. Beta features are not covered by the support SLA of GA features.

Collecting logs from an S3 bucket requires an agent-based deployment.

## Setup

### Enable model invocation logging

The `invocation` data stream needs Amazon Bedrock model invocation logging, sent to S3 or CloudWatch Logs. An account administrator turns it on for each AWS account and Region. For details, check the [Amazon Bedrock User Guide](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html).

1. Set up an [Amazon S3](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html#setup-s3-destination) or [CloudWatch Logs](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html#setup-cloudwatch-logs-destination) destination.
2. Enable logging, in the [Amazon Bedrock console](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html#model-invocation-logging-console) or with [the Amazon Bedrock API](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html#using-apis-logging).
3. Choose the data types to log, and include at least text. Without data delivery, the logs only hold metadata: the model, the caller, token counts and errors, but no prompts or responses.

**Sensitive data.** With data delivery enabled, the logs hold the full prompts and responses of every model call, which can include personal or confidential data. Restrict access to the `invocation` data stream.

### Collect the logs from S3

The integration reads S3 objects either from S3 notification events received through an SQS queue, or by polling the bucket. SQS notifications are preferred, because polling costs more and is slower. S3 notifications sent through SNS to SQS also work.

- For SQS notifications, set `queue_url`.
- For polling, set `bucket_arn` and `number_of_workers`.

Set one of `queue_url` and `bucket_arn`, not both.

Bedrock writes request and response bodies over 100 KB, and binary data such as images, as separate objects under the `data/` prefix of the bucket. When the whole bucket is read, these objects are also ingested as documents of their own, and `aws_bedrock.invocation.request_id` links them to their log record. To skip them, set **File Selectors** to a regex that only matches the log files, for example:

```yaml
- regex: '/[0-9]{2}/[^/]+\.json\.gz$'
```

### Collect the logs from CloudWatch

The integration reads the log events of all log streams in the log group you set, with the `FilterLogEvents` API. With a CloudWatch Logs destination, bodies over 100 KB are only kept if a large-data S3 location (`largeDataDeliveryS3Config`) is set in the Bedrock logging configuration.

## GenAI fields

The `invocation` data stream maps each model call to the ECS `gen_ai.*` fields, such as `gen_ai.operation.name`, `gen_ai.usage.input_tokens`, `gen_ai.tool.name` and `gen_ai.response.finish_reasons`. The `runtime` and `guardrails` data streams set `gen_ai.provider.name` to `aws.bedrock`, and `runtime` also sets the model and token counts.

- `gen_ai.request.model` is the model ID as Bedrock logs it (`modelId`). When the caller used an ARN, for example of an inference profile, an application inference profile, a prompt router or a provisioned model, it's the full ARN. `aws_bedrock.invocation.model_id` holds the same value. `gen_ai.response.model` is the model that served the request, when the response names it.
- `gen_ai.usage.input_tokens` includes cached input tokens.
- `gen_ai.response.finish_reasons` holds the reasons as the model returned them, such as `end_turn`, `tool_use` or `stop`. Each message in `gen_ai.output.messages` also has a `finish_reason` with the OpenTelemetry value: `stop`, `length`, `tool_call`, `content_filter` or `error`. A reason with no OpenTelemetry equivalent, such as `pause_turn`, is kept as the model returned it. A message with a tool call gets `tool_call` even when the model reports a normal stop, as the OpenAI Responses API (`completed`) and Cohere Command R (`COMPLETE`) do.
- `user.id` is the caller ARN (`identity.arn`). `user.name` is the role name for an assumed role, the user name without its path for an IAM user, and the user name for a federated user. It's not set for the root user. The session name of an assumed role goes to `related.user`, and to `user.email` when it's an email address.
- `event.outcome` describes the model invocation: `failure` when Bedrock returned an error, or when a guardrail intervened and the response includes the guardrail trace. Otherwise it's `success`. It doesn't describe the tools the model asked for.

**Messages.** `gen_ai.input.messages` and `gen_ai.output.messages` use the OpenTelemetry message shape for every model family: a list of messages, each with a `role` and a list of `parts`. Each part has a `type`:

- `text` and `reasoning`, with the text in `content`.
- `tool_call`, with `id`, `name` and `arguments`: a tool call that the model asked for.
- `tool_call_response`, with `id` and `response`: a tool result sent back to the model. `response` is a list of parts, like a message's. The tool's own status, Converse `status` or Anthropic `is_error`, stays on the part.
- `blob` and `uri` for images, documents and video, with their `modality`. Binary data is not copied, so `blob` parts have no `content`, although the OpenTelemetry schema requires it.
- `json`, with the object in `content`: a structured tool result, such as a Converse `json` block.
- `refusal`, with the refusal text in `content`, and `redacted_reasoning`, which has no content.

Any other block keeps its own type, with no content.

Tool results are always in `tool` messages, also for Converse and Anthropic requests, which send them inside a user turn. A request with a single prompt string (Llama, Mistral, DeepSeek, Titan Text, Claude 2) becomes one `user` message with the prompt as sent. The system prompt is in `gen_ai.system_instructions` and the tool definitions are in `gen_ai.tool.definitions`.

Values longer than 8191 characters in these fields stay in `_source` but aren't searchable. To search the whole request or response, including the system prompt and the tool definitions, use `aws_bedrock.invocation.input.body_text` and `aws_bedrock.invocation.output.body_text`. They hold the bodies as JSON text and are never cut. Versions before 3.0.0 removed values over 32766 characters, so expect larger documents and indices when requests are large, such as RAG prompts with many retrieved documents. Bedrock writes bodies over 100 KB to separate objects under the `data/` prefix of the bucket. When those objects are ingested, the document of a chat request or response object has the `body_text` field. Image and embedding objects don't.

**Tool calls.** `gen_ai.tool.name`, `gen_ai.tool.type` and `gen_ai.tool.call.id` list the tool calls in the model's response, in the order the model made them. Calls from earlier turns in the request aren't included. In `_source`, position `i` of each list is the same call. Aggregations, ES|QL and ML datafeeds read sorted, deduplicated values, so the pairing of names and IDs only exists in `_source`. Call IDs are unique, so `MV_COUNT(gen_ai.tool.call.id)` counts the calls.

Tool calls in `InvokeModelWithResponseStream` responses of Amazon Nova and OpenAI-compatible models aren't added to `gen_ai.output.messages`, which holds only their text. For Amazon Nova they aren't in `gen_ai.tool.*` either. Use Converse or ConverseStream when you need tool calls from these models. Bedrock logs those responses as one complete message. A stream from an OpenAI-compatible model that returns more than one choice (`n` greater than 1) also becomes a single output message, with the text of all choices and the finish reason of the last one.

### Fields removed in 3.0.0

Version 3.0.0 removes the `gen_ai.*` fields that are not part of ECS. Versions 2.4.0 and later already write the replacements, except `gen_ai.request.model` and the two `body_text` fields, which are new in 3.0.0. Update your detection rules, dashboards and queries:

| Removed field | Replacement |
|---|---|
| `gen_ai.system` | `gen_ai.provider.name` |
| `gen_ai.prompt` | `aws_bedrock.invocation.input.body_text` (same content). The messages are in `gen_ai.input.messages`, the system prompt in `gen_ai.system_instructions`, the tools in `gen_ai.tool.definitions` |
| `gen_ai.completion` | `aws_bedrock.invocation.output.body_text` (same content). The messages are in `gen_ai.output.messages` |
| `gen_ai.request.model.id` | `gen_ai.request.model`, also `aws_bedrock.invocation.model_id` |
| `gen_ai.request.model.type` | none |
| `gen_ai.request.model.version` | none |
| `gen_ai.request.model.role` | none (`role` in `gen_ai.output.messages`) |
| `gen_ai.request.model.description` | none |
| `gen_ai.request.model.instructions` | none (`gen_ai.system_instructions`) |
| `gen_ai.request.id` | `aws_bedrock.invocation.request_id`. It's also set on the documents of `data/` body objects. To count invocations, filter on `aws_bedrock.invocation.schema_type : *` |
| `gen_ai.request.timestamp` | none (`@timestamp`) |
| `gen_ai.response.timestamp` | `@timestamp` |
| `gen_ai.response.error_code` | `error.code` |
| `gen_ai.user.id` | `user.id` |
| `gen_ai.user.rn` | none (`user.id`) |
| `gen_ai.usage.prompt_tokens` | `gen_ai.usage.input_tokens` (includes cached tokens) |
| `gen_ai.usage.completion_tokens` | `gen_ai.usage.output_tokens` |
| `gen_ai.performance.response_time` | `event.duration` (nanoseconds) |
| `gen_ai.performance.start_response_time` | `aws_bedrock.invocation.first_byte_latency` |
| `gen_ai.performance.request_size` | none. In ES\|QL, `LENGTH(aws_bedrock.invocation.input.body_text)` |
| `gen_ai.performance.response_size` | none. In ES\|QL, `LENGTH(aws_bedrock.invocation.output.body_text)` |
| `gen_ai.guardrail_id` | `aws_bedrock.invocation.guardrail.id` |
| `gen_ai.policy.name`, `.action`, `.confidence`, `.match_detail.*` | `aws_bedrock.invocation.guardrail.policy.name`, `.action`, `.confidence`, `.match_detail.*` |
| `gen_ai.policy.violation` | none |
| `gen_ai.compliance.violation_detected`, `.violation_code` | `aws_bedrock.invocation.guardrail.compliance.violation_detected`, `.violation_code` |
| `gen_ai.compliance.request_triggered`, `.response_triggered` | none |
| `gen_ai.analysis.*`, `gen_ai.owasp.*`, `gen_ai.security.*`, `gen_ai.sentiment.*`, `gen_ai.text.*`, `gen_ai.threat.*` | none. These fields were defined but never written |
| `aws_bedrock.invocation.input.input_body_json_massive_hash`, `aws_bedrock.invocation.output.output_body_json_massive_hash`, `aws_bedrock.invocation.input.input_body_json_massive_length` | none. Bodies are no longer removed because of their size |
| Tags `gen_ai_prompt_removed` and `gen_ai_completion_removed` | none. 2.4.0 set them when it removed a large prompt or completion. Nothing is removed in 3.0.0, so they are no longer set. `completion_text_truncated` is still set |

In 2.x, `gen_ai.request.model` is an object, and in 3.0.0 it's a keyword. A data view that covers backing indices of both versions sees two types for that name, and documents from before the upgrade have no `gen_ai.request.model` value. Until the 2.x indices are deleted, use `aws_bedrock.invocation.model_id` for queries over both periods. It holds the same value in every version.

The shape of `gen_ai.input.messages` and `gen_ai.output.messages` also changes, from the Bedrock body format to the OpenTelemetry shape described in [Messages](#genai-fields). For example, the tool call IDs of a Converse response move from `gen_ai.output.messages.content.toolUse.toolUseId` to `gen_ai.output.messages.parts.id`. For per-call queries, use `gen_ai.tool.name` and `gen_ai.tool.call.id`.

## Troubleshooting

- **No prompts or responses in the `invocation` data stream.** Data delivery for that data type is off in the Bedrock logging configuration. See [Enable model invocation logging](#enable-model-invocation-logging).
- **`completion_text` ends early.** `aws_bedrock.invocation.output.completion_text` is cut at 32766 characters, and the document carries the `completion_text_truncated` tag. The whole response is in `aws_bedrock.invocation.output.body_text`.
- **No reasoning text in the responses.** The application that calls Bedrock must ask for it. For Anthropic Claude, set `thinking` (with adaptive thinking, also `thinking.display: "summarized"`). For Amazon Nova, set `reasoningConfig`.
- **Token totals from `runtime` look doubled.** Bedrock publishes each metric per model, as an account total, and per model again split by context window or image settings. `gen_ai.usage.*` is only set on the per-model rows, so sum that field rather than the raw metrics.

## Reference

### Logs

{{fields "invocation"}}

### Runtime metrics

The runtime metrics are `Invocations`, `InvocationLatency`, `InvocationClientErrors`, `InvocationServerErrors`, `InvocationThrottles`, `LegacyModelInvocations`, `InputTokenCount`, `CacheReadInputTokenCount`, `CacheWriteInputTokenCount`, `OutputTokenCount` and `OutputImageCount`.

{{event "runtime"}}
{{fields "runtime"}}

### Guardrails metrics

The guardrail metrics are `Invocations`, `InvocationLatency`, `InvocationClientErrors`, `InvocationServerErrors`, `InvocationThrottles`, `TextUnitCount` and `InvocationsIntervened`.

{{event "guardrails"}}
{{fields "guardrails"}}
