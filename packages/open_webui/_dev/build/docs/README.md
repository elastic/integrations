{{- generatedHeader }}
{{/*
This template can be used as a starting point for writing documentation for your new integration. For each section, fill in the details
described in the comments.

Find more detailed documentation guidelines in https://www.elastic.co/docs/extend/integrations/documentation-guidelines
*/}}
# Open WebUI Integration for Elastic

## Overview

[Open WebUI](https://openwebui.com/) is a self-hosted AI platform that gives users a chat interface to large language models from Ollama, OpenAI-compatible APIs, and other providers. The Open WebUI integration for Elastic collects the Open WebUI audit log and application log, including GenAI model usage, the Open WebUI user and group inventory, the feedback users give on model responses, and the token usage reported by the Open WebUI admin analytics. With it you can monitor who signs in, who changes users, roles, and configuration, which models are used and how many tokens they consume, and which prompts are sent to them.

### Compatibility

This integration was developed and tested against Open WebUI v0.14.3. Audit records with token usage (`model_usage`) require an Open WebUI version that writes them; earlier releases only write the HTTP request audit records.

Open WebUI Enterprise features (SCIM provisioning, SAML, LDAP, multi-factor authentication, and other features that need a license key) could not be tested: no trial license was available, so no Enterprise data was captured. The test data of this integration comes only from the open-source Open WebUI, and none of it covers Enterprise-only features. The pipelines contain mappings for the documented Enterprise audit routes and event fields (for example `/api/v1/auths/ldap`, `/api/v1/scim/v2/*` and `mfa` events); they are untested and might need adjustments when used with Enterprise features.

### How it works

The integration has these data streams:

- `audit`: Elastic Agent reads the Open WebUI audit log file (`audit.log`, one JSON object per line) with the `filestream` input. The agent must run on the host, or in a container, that can read the Open WebUI data directory.
- `application`: Elastic Agent reads the Open WebUI application log (the standard output and standard error of the server, captured in a file) with the `filestream` input. Open WebUI writes one JSON object per record when it runs with `LOG_FORMAT=json`.
- `event`: Elastic Agent receives Open WebUI event webhooks (one JSON event per request) with the `http_endpoint` input.
- `feedback`: Elastic Agent polls the Open WebUI REST API (`/api/v1/evaluations/feedbacks/list`) with the `cel` input, using the same API key, and collects each new or updated feedback (a thumbs up or down, with an optional reason and comment, on a model response).
- `usage`: Elastic Agent polls the Open WebUI admin analytics API (`/api/v1/analytics/tokens` and `/api/v1/analytics/users?metric=tokens`) with the `cel` input, using the same API key, and collects the token usage of each completed time window, one document per model and one per user. Open WebUI must run with `ENABLE_ADMIN_ANALYTICS=true`.
- `user`: Elastic Agent polls the Open WebUI REST API (`/api/v1/users/`) with the `cel` input, using the API key of an administrator account, and writes a snapshot of every user at each interval.
- `group`: Elastic Agent polls the Open WebUI REST API (`/api/v1/groups/`) with the `cel` input, using the same API key, and writes a snapshot of every group at each interval.

## What data does this integration collect?

The Open WebUI integration collects log messages of the following types:

- Audit logs: an HTTP request audit record for each audited state-changing request (sign-in, sign-out, sign-up, user, group, role and API key management, admin configuration, tools, functions, models, knowledge, chat completions, and so on), with the actor, source IP address, user agent, HTTP method, URL, status code and, depending on the audit level, the request and response bodies.
- Events: structured Open WebUI events sent by event webhooks, such as sign-ins, user, group, role, API key, model, tool, function, knowledge and configuration changes, chat responses, and provider failures.
- GenAI model usage: a `model_usage` audit record for each model call, with the model and the input and output token counts, linked to its HTTP request record. Chat completion records are mapped to the ECS `gen_ai.*` fields, including prompts and responses when the audit level captures bodies.
- User inventory: each Open WebUI user, with role, group membership, archive status, the OAuth and SCIM identifiers when present (not tested), and creation, update and last-active timestamps.
- Feedback: the rating, reason, comment and tags a user gives on a model response, with the rated model, the chat and message ids, and the user who gave it. The chat snapshot that Open WebUI can attach to a feedback is not collected.
- Token usage: input, output and total tokens and the message count per model and per user for each time window (one hour by default), from the admin analytics (the `chat_message` table of Open WebUI).
- Application logs: startup and configuration messages, warnings and errors with the module, function and line that logged them, exceptions with their stack trace, and the web server access log (including failed sign-ins).
- Group inventory: each Open WebUI group, with its name, description, creator, parent group, member count, permissions, and creation and update timestamps.

### GenAI fields

- `user.name` is the email address of the Open WebUI account, which is its sign-in name; `user.full_name` is the display name. All data streams derive them the same way (the `audit`, `event`, `application`, `feedback`, `usage` and `user` streams that carry a user).
- `gen_ai.provider.name` is not set: Open WebUI routes a model to any configured backend (Ollama or OpenAI-compatible connections), and the audit record does not say which backend served it. Use `gen_ai.request.model` and `url.path` (`/ollama/...`, `/openai/...`, `/api/chat/completions`) instead.
- A model call produces two records with `gen_ai.operation.name`: the HTTP request record (`event.action: chat-completion`, `text-completion` or `embeddings`, with the prompt and response when bodies are captured), and a `model_usage` record (`event.action: model-usage`). The `model_usage` record has the same `open_webui.audit.request_id` as the `event.id` of its HTTP record, so join on `open_webui.audit.request_id = event.id`. Open WebUI writes one `model_usage` record for each model call that returned token usage, so a request that runs tools, or background tasks (`open_webui.audit.task`), can have several; the record has no prompt, response or chat id. The HTTP record of a call that has a `model_usage` record carries no `gen_ai.usage.*`, so summing the tokens of all documents does not count a call twice. To count model calls or tokens, filter on `event.action: model-usage`.
- Open WebUI writes no `model_usage` record for its direct proxy routes (`/openai/*` and `/ollama/*`). For those, `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens` come from the token counts that the response reports (OpenAI `usage`, Ollama `prompt_eval_count` and `eval_count`, Responses API `usage`), when the logged response body is complete. An embeddings response lists the vectors before the counts, so the 2048-byte default body limit usually cuts the counts off. The integration keeps the input token count (`gen_ai.usage.input_tokens`) of an embeddings record when the response still holds it, or when a readable count remains in a truncated body, and sets no output tokens; otherwise the record has no tokens.
- Streamed responses are logged as the raw stream text (server-sent events for OpenAI, Anthropic and Responses API streams, NDJSON for Ollama), cut at `MAX_BODY_LOG_SIZE` bytes. The integration decodes OpenAI Chat Completions, Anthropic Messages, Ollama, and OpenAI Responses API streams and joins the deltas into `gen_ai.output.messages` (text, reasoning and tool calls), with `gen_ai.response.id`, `gen_ai.response.model` and `gen_ai.response.finish_reasons`. A stream that is longer than the limit loses its end (the finish reason, and the usage that a stream reports last), and the partial output is tagged `open_webui_response_object_invalid_json`. Most real answers are longer than the default 2048 bytes. A chat that the web interface runs asynchronously (response `{"status": true, "run_ids": [...]}`) delivers the answer over the websocket: the HTTP record has the request, the run ids (`open_webui.audit.run_ids`) and no output. Open WebUI does not log the response of those calls anywhere in the audit log.
- A native Anthropic connection (Open WebUI passes `/api/v1/messages` through to it unchanged) probably has neither a `model_usage` record nor tokens in the integration's `gen_ai.usage.*`: this follows from the Open WebUI source (the passthrough does not call the usage logger) and was not tested against a real Anthropic or LiteLLM connection.
- The `feedback` data stream sets `gen_ai.request.model` to the model that was rated and `gen_ai.conversation.id` to the chat id of saved chats only. It is not a model call, so it has no `gen_ai.operation.name` or token counts.
- The `usage` data stream is a usage metric (`event.kind: metric`): each document is the total of one time window for one model or one user, so it has `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens` as bucket totals, `gen_ai.request.model` on model documents, and no `gen_ai.operation.name`. Summing `gen_ai.usage.*` over all documents of one scope (`open_webui.usage.scope`) gives the total; do not add both scopes, they count the same tokens.
- `gen_ai.conversation.id` is the Open WebUI chat id of saved chats. Temporary, channel and folder chats have no stable chat id; their id is kept in `open_webui.audit.chat_id`.
- When a response contains tool calls, `gen_ai.tool.name`, `gen_ai.tool.type` and `gen_ai.tool.call.id` list them in generation order in `_source`. Keyword doc values (used by aggregations, ES|QL and machine learning) are sorted and deduplicated, so the pairing of names and ids exists only in `_source`. Use `MV_COUNT(gen_ai.tool.call.id)` to count the calls.

### Supported use cases

- Detect suspicious authentication activity, such as repeated failed sign-ins, sign-ins from unusual locations, and changes to authentication settings.
- Audit privileged changes: users promoted to `admin`, new API keys, changes to authentication, connection and permission settings, and new tools or functions (which run code on the Open WebUI server).
- Monitor GenAI usage and cost by user and model with token counts.
- Investigate prompts and responses, for example to look for prompt injection or sensitive data being sent to models.
- Keep an inventory of Open WebUI users, their roles, and how they were provisioned.

## What do I need to use this integration?

- Open WebUI with audit logging enabled (see below).
- For the `audit` data stream: an Elastic Agent that can read the Open WebUI audit log file.
- For the `application` data stream: an Elastic Agent that can read a file that holds the Open WebUI standard output and standard error (see below).
- For the `usage` data stream: Open WebUI v0.14.3 or later with `ENABLE_ADMIN_ANALYTICS=true` (the default of that release). When it is `false`, the analytics API is not served and the data stream reports an error.
- For the `user`, `group`, `feedback` and `usage` data streams: the base URL of your Open WebUI instance, and an API key of an Open WebUI administrator account. API keys must be enabled in Open WebUI (**Admin Panel > Settings > General > Enable API Keys**, or `ENABLE_API_KEYS=true`).

## How do I deploy this integration?

This integration supports both Elastic Managed and Agent-based installations. The `audit` and `application` data streams read local files and the `event` data stream (`http_endpoint`) listens on a port that Open WebUI must reach, so these three are only available with Agent-based installation. Only the REST API data streams (`user`, `group`, `feedback` and `usage`) can run as an Elastic Managed (agentless) integration. The package therefore offers the file and webhook inputs only in the default deployment mode.

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

### Set up steps in Open WebUI

#### Enable the audit log

Audit logging is disabled by default. Set these environment variables on the Open WebUI server or container and restart it:

| Variable | Recommended value | Description |
|---|---|---|
| `AUDIT_LOG_LEVEL` | `METADATA`, `REQUEST` or `REQUEST_RESPONSE` | `METADATA` logs who did what. `REQUEST` also logs request bodies (including prompts). `REQUEST_RESPONSE` also logs response bodies (including model answers). The default, `NONE`, disables auditing. |
| `AUDIT_EXCLUDED_PATHS` | `/folders` | Paths that are not audited. The default, `/chats,/chat,/folders`, excludes chat completions, so no GenAI model usage records are written. Remove `/chat` to audit model usage. |
| `AUDIT_LOGS_FILE_PATH` | `/app/backend/data/audit.log` (default) | Location of the audit log. |
| `AUDIT_LOG_FILE_ROTATION_SIZE` | `10MB` (default) | Size at which the file is rotated. Rotated files are zip-compressed and are not read. |
| `MAX_BODY_LOG_SIZE` | `2048` (default) | Maximum number of bytes of each request and response body that is logged. Larger bodies are truncated. |

Request and response bodies can contain prompts, model answers and other sensitive data. Open WebUI redacts values of keys named like `password`, `secret`, `token` or `key`, and never logs bodies of the `/api/v1/auths` and `/oauth` endpoints. Choose the audit level that matches your data-handling policy.

The URL path of an event webhook is the credential of the `event` data stream, so the integration redacts it. In the audit records of the webhook configuration routes (`/api/events/webhooks`) and of a user's notification `webhook_url`, the URL keeps its scheme and host and the rest is replaced with `<redacted>` in `open_webui.audit.request_object`, `open_webui.audit.response_object` and `event.original`, including bodies that Open WebUI truncated. The token in the path of a channel webhook (`/channels/webhooks/{id}/{token}`) or an automation webhook (`/automations/hooks/{id}/{token}`) is replaced with `redacted` in the `audit` and `application` data streams. The audit log file and the application log file themselves still contain the original values, so restrict read access to them.

When Open WebUI runs in Docker, mount its data directory (for example the `open-webui` volume at `/app/backend/data`) into the Elastic Agent container, or run Elastic Agent on the Docker host and point it at the volume path.

#### Capture the application log

Open WebUI writes its application log to standard output, not to a file, so the output must be captured in a file that Elastic Agent can read. Set `LOG_FORMAT=json` to get one JSON object per record (the default is loguru text, which the data stream parses too, but JSON is more reliable). `GLOBAL_LOG_LEVEL` sets the verbosity (`INFO` by default).

| Variable | Recommended value | Description |
|---|---|---|
| `LOG_FORMAT` | `json` | One JSON object per log record: `ts`, `level`, `msg`, `caller` (`module:function:line`), and, when present, `extra` and `error` (`type`, `message`, `stacktrace`). |
| `GLOBAL_LOG_LEVEL` | `INFO` (default) | Minimum level of the records that are logged. |
| `ENABLE_OTEL` and `ENABLE_OTEL_LOGS` | optional | When OpenTelemetry is enabled, `extra` carries `trace_id` and `span_id`, which the data stream maps to `trace.id` and `span.id`. |

Choose one way to capture the output:

- Redirect the output of the process to a file, for example `open-webui serve >> /var/log/open_webui/app.log 2>&1`, and use `/var/log/open_webui/*.log` (the default) as **Paths**. Rotate the file with `logrotate` using `copytruncate`.
- With Docker, use the default `json-file` logging driver, install Elastic Agent on the Docker host, enable **Docker json-file logs** and set **Paths** to the log file of the Open WebUI container, `/var/lib/docker/containers/<container id>/<container id>-json.log`. Do not use a glob that matches the logs of other containers. Elastic Agent unwraps the Docker envelope and the data stream records the output stream in `open_webui.application.stream`.

The files hold three kinds of lines: JSON records, plain-text lines (the start-up banner, uvicorn lines, `pip` and download progress, loguru text records) and multi-line Python tracebacks. The data stream parses the JSON records and keeps every other line as `message` with the tag `open_webui_plain_text`. A traceback printed outside a JSON record becomes one event with the message line that uvicorn writes in front of it (`Exception in ASGI application`, optionally prefixed with `ERROR:`) as `message`; the traceback is kept in `error.stack_trace`, with the exception type in `error.type` and the exception text in `open_webui.application.error_message`. A chained exception (`During handling of the above exception, another exception occurred:` or `The above exception was the direct cause of the following exception:`) and an exception group (`+ Exception Group Traceback`, which starts its own event and is never appended to the record before it) are one event as well. The last line of a traceback is recognised by its exception name followed by `:` or the end of the line: a module-qualified name (`httpx.ReadTimeout`), a name that ends in `Error`, `Exception`, `Timeout`, `Interrupt`, `Exit` or `Cancelled`, or a built-in such as `StopIteration`; an unqualified name with another ending is not joined: `error.type` is that of the last exception of the chain, or of the exception group itself, so one error is counted once. A line that starts with `{` but is not valid JSON is kept as plain text with the tag `open_webui_invalid_json`.

The `application` log also contains the web server access log, which duplicates the HTTP requests in the audit log without the user, the request body and the user agent. Records of requests are mapped to `http.*`, `url.*` and `source.*`. Sign-in (`/api/v1/auths/signin`, `/api/v1/auths/ldap`) and sign-out requests are categorized as `authentication` events, so a failed sign-in has `event.action: signin` and `event.outcome: failure`. For authoritative auditing use the `audit` data stream.

#### Send events with an event webhook

Open WebUI can send each event (for example `auth.logged_in`, `user.role_updated`, `tool.created`, `chat.response_completed` or `model.provider_request.failed`) to a webhook. The `event` data stream receives them with an HTTP endpoint on Elastic Agent. Unlike the audit log, it doesn't need file access to the Open WebUI server.

1. In Kibana, enable **Collect Open WebUI events via webhook** and set:
   - **Listen Address** and **Listen Port**: the address and port the agent listens on, for example `0.0.0.0` and `9596`.
   - **Webhook URL Path**: a hard-to-guess path, for example `/open_webui/` followed by at least 32 random characters. Open WebUI can't send authentication headers or signatures with webhooks, so this path is the shared secret. The integration stores it as a Fleet secret, so it isn't shown in the policy or the integration form after you save it. Enable TLS (**SSL Configuration**) and restrict network access to the port.
2. In Open WebUI, go to **Admin Panel > Settings > Webhooks** (or call `POST /api/events/webhooks`) and add a webhook with the URL of the agent endpoint, for example `https://elastic-agent.example.com:9596/open_webui/<secret>`, and the events to send (`*` for all events, or patterns such as `auth.*`).
3. Open WebUI refuses webhook URLs that resolve to private or loopback IP addresses. If the agent is on a private network, set `ENABLE_LOCAL_WEB_FETCH=true` on the Open WebUI server.

Open WebUI sends each event once and does not retry failed deliveries, so events sent while the agent is unavailable are lost. Use the audit log if you need a complete record. Open WebUI removes keys such as `password`, `token`, `secret` and `*_key` from event data, and truncates strings longer than 1000 characters.

#### Optional: send OpenTelemetry traces, metrics and logs

This integration does not collect OpenTelemetry data, but Open WebUI can export traces, metrics (request counts, request durations, user counts) and application logs with OTLP. To send them to Elastic, run an [EDOT Collector](https://www.elastic.co/docs/reference/opentelemetry) next to Open WebUI, or use the managed OTLP endpoint of your Elastic deployment, and set these environment variables on Open WebUI:

| Variable | Value |
|---|---|
| `ENABLE_OTEL` | `true` |
| `ENABLE_OTEL_TRACES`, `ENABLE_OTEL_METRICS`, `ENABLE_OTEL_LOGS` | `true` for each signal to export |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | The collector endpoint, for example `http://edot-collector:4317` |
| `OTEL_OTLP_SPAN_EXPORTER` | `grpc` (default) or `http` |
| `OTEL_SERVICE_NAME` | `open-webui` (default) |

Open WebUI only supports basic authentication for its OTLP exporters (`OTEL_BASIC_AUTH_USERNAME`, `OTEL_BASIC_AUTH_PASSWORD`). If your OTLP endpoint needs an API key, send the data to an EDOT Collector and let the collector authenticate to Elastic. The data appears in Elastic Observability (APM and logs), separately from the data streams of this integration.

#### Create an API key

1. Sign in to Open WebUI as an administrator.
2. Go to **Settings > Account > API Keys** and create an API key.
3. Copy the key (it starts with `sk-`).

Use a dedicated administrator account for the integration so that its activity is easy to identify in the audit log.

#### Vendor resources

- [Open WebUI environment variable configuration](https://docs.openwebui.com/getting-started/env-configuration)
- [Open WebUI API endpoints](https://docs.openwebui.com/getting-started/api-endpoints)

### Set up steps in Kibana

1. In Kibana, go to **Management > Integrations** and search for **Open WebUI**.
2. Click **Add Open WebUI**.
3. To collect the application log, enable **Open WebUI application logs from files**, set **Paths** to the file that holds the captured output and, for Docker `json-file` logs, enable **Docker json-file logs**.
4. To collect audit logs, enable **Open WebUI audit logs from files** and set **Paths** to the location of the audit log, as seen by Elastic Agent.
5. To collect users, groups, feedback and token usage, enable **Collect Open WebUI data via the REST API** for the `user`, `group`, `feedback` and `usage` data streams, and set:
   - **URL**: the base URL of Open WebUI, for example `https://openwebui.example.com`.
   - **API Key**: the administrator API key.
   - Optionally, the collection **Interval** of each data stream.
6. Save the integration and add it to an agent policy.

### Validation

1. Sign in to Open WebUI, or make any change in the admin panel, to produce an audit record.
2. In Kibana, go to **Discover** and filter on `data_stream.dataset : "open_webui.audit"`. You should see the event, for example with `event.action: signin`.
3. To check the application log, filter on `data_stream.dataset : "open_webui.application"`. JSON records have `log.level` and `log.logger`; other lines have the tag `open_webui_plain_text`.
4. Filter on `data_stream.dataset : "open_webui.user"` or `"open_webui.group"` to see the user and group inventory after the first collection interval.
5. Filter on `data_stream.dataset : "open_webui.event"` to see the webhook events, `"open_webui.feedback"` to see the feedback on model responses, and `"open_webui.usage"` to see the token usage of completed time windows (the first window is collected after it ends).

### Dashboards

The integration installs four dashboards. Each one has controls only for fields that every panel of the dashboard can filter on, so a selection never empties a panel that has no such field.

- **[Logs Open WebUI] Security & Audit**: audit data. Activity over time, sign-in success and failure by method, failed requests, user, group and configuration changes, and top source IPs, users and countries.
- **[Logs Open WebUI] Application & Webhooks**: `application` and `event` data. Application errors and warnings, log levels and HTTP status codes of the application log, and the webhook events by action.
- **[Logs Open WebUI] GenAI Usage**: audit `gen_ai.*` data, the `usage` data stream (per model) and the `feedback` data stream. Model requests, conversations and active users, token consumption per model, and feedback ratings per model. The Model control filters every panel.
- **[Logs Open WebUI] Inventory**: the `user`, `group` and `usage` data streams. Users by role and sign-in provider, pending users, groups and member counts, and token usage per user across all models (the user records of the analytics API have no model, so that table is not on the GenAI Usage dashboard). Each user and group is counted once, from its most recent snapshot in the selected time range.

Token totals come from the `usage` data stream (Open WebUI analytics, which needs `ENABLE_ADMIN_ANALYTICS`). The model request counts come from the audit log, which only contains chat requests when `AUDIT_LOG_LEVEL` is `REQUEST` or `REQUEST_RESPONSE`. Panels stay empty for data streams you have not enabled.

## Troubleshooting

- No audit events: check that `AUDIT_LOG_LEVEL` is not `NONE`, that `ENABLE_AUDIT_LOGS_FILE` is not `false`, and that the agent can read the file configured in **Paths**.
- No application log events: Open WebUI writes the log to standard output, so check that the output is captured in a file, that the file matches **Paths**, and that the agent can read it. Enable **Docker json-file logs** only for Docker log files; without it, every Docker line is an unparsed JSON envelope, and with it on a plain file, the lines are not read.
- Application log events have no `log.level` or `log.logger`: Open WebUI runs without `LOG_FORMAT=json` and the line is not in the loguru text format. Events tagged `open_webui_invalid_timestamp` have a `ts` that is not an ISO 8601 time from 1970 on, or a loguru text time that is not valid; `@timestamp` is then the time of collection (or the Docker log time).
- Events tagged `open_webui_invalid_timestamp` in the `event` data stream have a `created_at` (or an `actor.created_at` or `actor.updated_at`) that is not a number of seconds or milliseconds between 1970 and year 9999; the value is dropped and `@timestamp` is the time of collection.
- Tags that report a value that could not be parsed and was left out instead of failing the event: `open_webui_invalid_url` (the request URL cannot be split into `url.*`), `open_webui_invalid_source_ip` (the source address is not an IP address; `source.address` is kept), `open_webui_invalid_usage` (a token count of a model usage record is not a number) and `open_webui_unparsed_access_record` (an `application` line that looks like an access record but does not match).
- Audit records of requests to a path that Open WebUI does not know have `event.action` `<method>-request` and the route `/<prefix>/{other}`; unknown path segments after a known resource are shown as `{other}` in `open_webui.audit.route`, so scanning does not add values to `event.action`. For a route that is not in the integration's route table, `event.action` is `<resource>-<operation>`: the operation is the last known verb among the path segments (`create`, `update`, `delete`, `toggle`, `export`, `search`, and so on), or one taken from the HTTP method when there is none (`DELETE` always gives a `delete`, a `GET` never gives a verb that changes something, so `GET /api/v1/chats/share/{id}` is `chat-share-read`). `event.type` follows the operation (`creation`, `change`, `deletion`, or `access` and `info` for reads and tests); the `authentication` category only uses `start`, `end` and `info`. The path segments `/ollama/api/chat/0` and `/openai/models/0/load` carry a connection index, which is shown as `{idx}` in the route.
- A loguru text record has no time zone. The pipeline reads it as UTC (the time zone of the official container image); set `event.timezone` with a processor (for example `add_locale`) when the server runs in another time zone.
- No GenAI model usage events: remove `/chat` from `AUDIT_EXCLUDED_PATHS`. The default value excludes chat completions from auditing.
- No prompts or responses in `gen_ai.input.messages` and `gen_ai.output.messages`: set `AUDIT_LOG_LEVEL` to `REQUEST` or `REQUEST_RESPONSE`. Bodies longer than `MAX_BODY_LOG_SIZE` are truncated; such events are tagged `open_webui_request_object_invalid_json` or `open_webui_response_object_invalid_json` (also a stream that ends without its end marker), and the parts that could be parsed are kept.
- Audit records of GET requests are missing: Open WebUI only audits `POST`, `PUT`, `PATCH` and `DELETE` requests unless `ENABLE_AUDIT_GET_REQUESTS=true`.
- The `usage` data stream reports HTTP 404 or 403: set `ENABLE_ADMIN_ANALYTICS=true` in Open WebUI (a disabled analytics API is not served and answers 404), and use the API key of an administrator.
- The `usage` data stream has no data for recent windows: a window is collected only after it ended and **Collection delay** (5 minutes) has passed. After the first run or an outage it collects at most **Maximum windows per run** windows per interval, oldest first, so a long backlog is caught up over several runs, and no document appears until the catch-up reaches a window with usage (with **Initial interval** 720h and the default of 48 windows per run, that takes 15 runs). Set **Initial interval** no longer than the retention you need, or raise **Maximum windows per run** (up to 300) to catch up in fewer runs.
- The `user`, `group` or `feedback` data stream reports HTTP 401: check that the API key belongs to an administrator and that API keys are enabled in Open WebUI.

## Performance and scaling

The `user` data stream reads 30 users per request and collects the full user list at every interval. For large instances, use a longer interval. A run reads at most 1,000 pages (30,000 users); a larger inventory is continued by the next run from where the previous run stopped. The `group` data stream reads all groups in a single request. The `feedback` data stream reads 30 feedbacks per request, newest first, and stops at the first one that is older than the last collected feedback, so a regular poll is one request. The `usage` data stream makes two requests per window (the models, then the users in pages of 500) and at most 48 windows per run by default (the setting is limited to 300: the CEL input stops a run after 1,000 executions, which is about 500 windows, or fewer when a window has more than one page of users, and the next run continues one interval later), so an hourly run is about two requests once it has caught up. Every document of the four REST API data streams carries `service.address`, the host, port and path of the configured URL (without credentials). It is part of the document ID, so several Open WebUI instances can be collected into the same namespace without their documents replacing each other.

### Usage windows

The `usage` data stream collects fixed windows aligned to multiples of **Window size** (UTC). The API bounds are inclusive epoch seconds, so a window `[start, end)` is requested as `start_date=start` and `end_date=end-1`; consecutive windows neither overlap nor leave a gap. The saved position is the end of the last completed window. `@timestamp` is the start of the window (`event.start`; `event.end` is its end), not the collection time. The document ID is a hash of the window and the model or user, so a window read twice is stored once. Open WebUI counts only messages that have a model and, for tokens, recorded usage; messages saved after a window was collected are not added to it, which is why the collection delay exists. Models and users with no tokens in a window are not returned by Open WebUI, so a window without usage produces no documents.

### Data retention of the user inventory

The `user` data stream collects the full user list at every interval. To bound storage, each document gets an ID derived from the user record and the UTC day of collection: an unchanged user is stored once per day, and any change to a user, including new activity, is stored at the next collection. The data stream keeps 30 days of data:

- On Elastic Cloud Hosted and self-managed deployments, the `logs-open_webui.user-default_policy` ILM policy rolls over the backing index after 7 days or 50 GB and deletes it 23 days after rollover. To change it, edit the ILM policy in **Stack Management > Index Lifecycle Policies**.
- On Elastic Cloud Serverless, the data stream lifecycle keeps data for 30 days. To change it, use `PUT _data_stream/logs-open_webui.user-<namespace>/_lifecycle` with a new `data_retention`.

The `group` data stream works the same way: an unchanged group is stored once per day (a change to a group, including its member count, is stored at the next collection), with the `logs-open_webui.group-default_policy` ILM policy and a 30 day data stream lifecycle.

### Volume of the application log

At `GLOBAL_LOG_LEVEL=INFO`, Open WebUI writes a record for every HTTP request (the uvicorn access log) in addition to its own messages. Raise the level to `WARNING` to keep only warnings and errors, or drop access records with an Elastic Agent `drop_event` processor (for example on `message` matching `HTTP/1.1`).

### Volume of the audit log

The `audit` log grows with every audited request. With `REQUEST_RESPONSE`, each record can contain up to twice `MAX_BODY_LOG_SIZE` bytes of body data.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used

{{ inputDocs }}

### API usage

These APIs are used with this integration:

- `GET /api/v1/users/`: lists users, 30 per page, for the `user` data stream.
- `GET /api/v1/groups/`: lists all groups, for the `group` data stream.
- `GET /api/v1/evaluations/feedbacks/list?order_by=updated_at&direction=desc&page=N`: lists feedbacks, 30 per page, newest update first, for the `feedback` data stream.

- `GET /api/v1/analytics/tokens?start_date=S&end_date=E`: token usage per model in a window, for the `usage` data stream (requires `ENABLE_ADMIN_ANALYTICS=true`).
- `GET /api/v1/analytics/users?metric=tokens&start_date=S&end_date=E&skip=N&limit=500`: message count and token usage per user in a window, for the `usage` data stream.

### Vendor documentation links

- [Open WebUI documentation](https://docs.openwebui.com/)
- [Open WebUI on GitHub](https://github.com/open-webui/open-webui)

### Data streams

#### audit

The `audit` data stream provides events from the Open WebUI audit log of the following types: HTTP request audit records and GenAI model usage records.

##### audit fields

{{ fields "audit" }}

##### audit sample event

{{ event "audit" }}

#### application

The `application` data stream provides records of the Open WebUI application log (`event.kind: event`). With `LOG_FORMAT=json` a record maps to `message` (`msg`), `log.level` (`warn` becomes `warning`, `fatal` becomes `critical`), `log.logger`, `log.origin.function` and `log.origin.file.line` (from `caller`), `error.type` and `error.stack_trace` (from `error`; `error.message` is not set from the application error because it only reports ingest pipeline failures; the text of the exception is in `open_webui.application.error_message`, taken from the `message` of the error object or from the last line of the traceback, and the log message stays in `message`), `trace.id` and `span.id`, and the remaining keys of `extra` in the flattened `open_webui.application.extra` field (objects nested deeper than 20 levels are stored as JSON strings). `@timestamp` is the `ts` of the record. Other lines are kept as `message` with the tag `open_webui_plain_text`.

`event.category` is `web` for records of HTTP requests (with `event.type: access`, and `error` for status 500 and above), `authentication` and `web` for sign-in and sign-out requests, and `process` for every other record. The level of a record is in `log.level`, not in the categorization.

##### application fields

{{ fields "application" }}

##### application sample event

{{ event "application" }}

#### event

The `event` data stream provides Open WebUI events received from an event webhook.

##### event fields

{{ fields "event" }}

##### event sample event

{{ event "event" }}

#### feedback

The `feedback` data stream provides the feedback users give on model responses (`event.kind: event`), one document per feedback update. `@timestamp` is the time the feedback was last updated.

On the first run the data stream collects feedback updated within **Initial interval** (one year by default), walking the pages newest first. The cutoff of that first walk is fixed when the walk starts and kept in the cursor, so it does not move while the walk is paused or resumed across runs or restarts. Later runs stop at the first feedback older than the last one collected minus 60 seconds; the margin covers records that become visible late, for example when Open WebUI replicas have slightly different clocks. A feedback that a user edits is collected again as a new document. The document ID is a hash of the feedback id, its update time (which has a resolution of one second) and its content, so a feedback that is read twice is stored once, while two edits within the same second are both stored. The pages are offsets into a list that changes while it is read: when the total reported by Open WebUI falls between two requests (feedbacks were deleted), the walk goes back to the page before the change and reads it again, so no feedback is skipped; after five such repeats in one walk the last collected time is not advanced and the next run repeats the range. The walk is bounded: it ends at a short page, a repeated page, or after 1000 pages, and the next run continues an unfinished walk.

Open WebUI can attach a snapshot of the whole chat to a feedback. The snapshot holds the prompts and responses, so it is dropped by the agent and never collected; the chat and message ids stay in `open_webui.feedback.chat_id` and `open_webui.feedback.message_id`. Any other `data` and `meta` content is kept in the flattened `open_webui.feedback.data` and `open_webui.feedback.meta` fields (objects nested deeper than 20 levels are stored as JSON strings). The `comment` is free text from the user and may be sensitive.

##### feedback fields

{{ fields "feedback" }}

##### feedback sample event

{{ event "feedback" }}

#### group

The `group` data stream provides a snapshot of the Open WebUI group inventory, as `event.kind: asset` entity records (`entity.sub_type: open_webui_group`). The list endpoint does not return the members of a group, only `member_count`; use the `group.id` values in `user.group.id` of the `user` data stream to relate users to groups.

##### group fields

{{ fields "group" }}

##### group sample event

{{ event "group" }}

#### usage

The `usage` data stream provides the token usage from the Open WebUI admin analytics (`event.kind: metric`), one document per window and model (`open_webui.usage.scope: model`) and one per window and user (`open_webui.usage.scope: user`). Token counts are in `open_webui.usage.*_tokens` and in `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens`; `@timestamp` is the start of the window. See [Usage windows](#usage-windows) for how windows are collected. It is a regular logs data stream rather than a time series data stream, because the documents are per window and the model or user is not a fixed dimension set.

##### usage fields

{{ fields "usage" }}

##### usage sample event

{{ event "usage" }}

#### user

The `user` data stream provides a snapshot of the Open WebUI user inventory.

##### user fields

{{ fields "user" }}

##### user sample event

{{ event "user" }}

{{ ilm }}

{{ transform }}
