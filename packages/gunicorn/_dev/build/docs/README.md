{{- generatedHeader }}
# Gunicorn Integration for Elastic

## Overview

The Gunicorn integration collects and parses the access and error logs of [Gunicorn](https://gunicorn.org), the Python WSGI HTTP server. It turns each log line into ECS fields (`http.*`, `url.*`, `source.*`, `user_agent.*`, `event.duration`, `process.pid`) so you can chart traffic, status codes, slow requests, and worker restarts.

### Compatibility

Tested with Gunicorn 23.0.0. All built-in worker classes are supported, as is the ASGI `uvicorn_worker.UvicornWorker`:

| Worker class | Access log written by | Format parsed |
|---|---|---|
| `sync`, `gthread`, `gevent`, `eventlet` | Gunicorn | `combined` (default) or `extended` |
| `tornado` | Tornado (`tornado.access`) | `tornado` |
| `uvicorn_worker.UvicornWorker` | Uvicorn (`uvicorn.access`) | `uvicorn` |

The worker class only changes how requests are served, not the log layout. The two exceptions are the Tornado and Uvicorn workers, which bypass Gunicorn's access logger and use their own layouts. The integration detects the layout automatically and records it in `gunicorn.access.format`.

### How it works

Elastic Agent reads the log files with a `filestream` input and sends each line to the data stream's ingest pipeline. The same pipelines can be applied to Gunicorn logs collected by the Docker integration, see [Use with the Docker integration](#use-with-the-docker-integration).

## What data does this integration collect?

The integration collects two types of logs:

* **Access logs** (`gunicorn.access`): one event per HTTP request.
* **Error logs** (`gunicorn.error`): Gunicorn's own log, such as worker boot, timeouts, signals, and tracebacks. Multi-line tracebacks are joined into a single event.

### Supported use cases

* Traffic, latency, and error-rate dashboards for Python web applications.
* Detecting worker timeouts and crash loops.
* Comparing behavior across worker classes.

## What do I need to use this integration?

* Elastic Agent running on the host (or able to read the container logs).
* **Access logging enabled in Gunicorn.** It is off by default. Set `--access-logfile <path>` (or `-` for stdout) or `accesslog` in `gunicorn.conf.py`.

## How do I deploy this integration?

### Agent-based deployment

Install Elastic Agent as described in the [Elastic Agent installation guide](https://www.elastic.co/docs/reference/fleet/install-elastic-agents). You can install only one Elastic Agent per host.

### Set up steps in Gunicorn

Write both logs to files, or to stdout/stderr when running in a container. See the Gunicorn [settings reference](https://gunicorn.org/reference/settings/) for [`accesslog`](https://gunicorn.org/reference/settings/#accesslog), [`errorlog`](https://gunicorn.org/reference/settings/#errorlog) and [`access_log_format`](https://gunicorn.org/reference/settings/#access_log_format):

```python
# gunicorn.conf.py
accesslog = "/var/log/gunicorn/access.log"
errorlog = "/var/log/gunicorn/error.log"
```

No other change is required: the integration parses Gunicorn's default access log format. To also capture the request time and the worker pid, use the **extended** format. It appends `%(L)s %(p)s` to the default:

```python
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s" %(L)s %(p)s'
```

Other custom formats are not supported, and lines that do not match are tagged with `event.kind: pipeline_error`.

For the Tornado worker, only responses with status 400 and above are logged by default. To log every request, enable `INFO` level for the `tornado.access` logger.

### Set up steps in Kibana

1. In Kibana, go to **Management → Integrations** and search for **Gunicorn**.
2. Select **Add Gunicorn** and add the log file paths for the access and error logs.
3. Save the integration to an Elastic Agent policy.

### Use with the Docker integration

Gunicorn's own docs cover [running it in Docker](https://gunicorn.org/guides/docker/). In a container, set `accesslog = "-"` (stdout) and `errorlog = "-"` (stderr). Docker records which stream each line came from, which is what lets the two logs be told apart. Choose one of these options:

1. **Read the Docker json-file logs with this integration (recommended).** Add the integration and set the **Paths** of both data streams to `/var/lib/docker/containers/<container-id>/*-json.log`. Then give each data stream its own **Parsers** value so that access lines (stdout) and error lines (stderr) are not mixed:

   Access logs data stream:

   ```yaml
   - container:
       stream: stdout
       format: docker
   ```

   Error logs data stream:

   ```yaml
   - container:
       stream: stderr
       format: docker
   ```

   The error data stream appends its multiline parser after yours, so tracebacks are joined into a single event. This only works when access and error logs use different streams. If you send both to stdout, use option 2 for single-line events.

2. **Keep the Docker integration and reroute the events.** The `container_logs` data stream collects the raw lines. This pipeline sends well-formed Gunicorn lines to the data streams of this integration, whose pipelines then parse them. Adjust the image name check to match your containers. The integration must be installed so the `gunicorn.access` and `gunicorn.error` data streams exist. Fleet runs the `logs-docker.container_logs@custom` pipeline for the Docker integration's `container_logs` data stream. If your events stay in `docker.container_logs`, set `pipeline: logs-docker.container_logs@custom` in the **Custom configurations** of the Docker input, or use option 1.

   ```json
   PUT _ingest/pipeline/logs-docker.container_logs@custom
   {
     "processors": [
       {
         "reroute": {
           "tag": "reroute_gunicorn_error",
           "if": "ctx.container?.image?.name != null && ctx.container.image.name.contains('gunicorn') && ctx.message =~ /^\\[\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2} [+-]\\d{4}\\] \\[\\d+\\] \\[[A-Z]+\\] /",
           "dataset": "gunicorn.error"
         }
       },
       {
         "reroute": {
           "tag": "reroute_gunicorn_access",
           "if": "ctx.container?.image?.name != null && ctx.container.image.name.contains('gunicorn') && ctx.message =~ /^(\\S+ \\S+ \\S+ \\[[^\\]]+\\] \\\"|\\S+:\\d+ - \\\"|\\d{3} [A-Z-]+ \\S+ \\()/",
           "dataset": "gunicorn.access"
         }
       }
     ]
   }
   ```

   Limitations: this approach sees each line on its own, so multi-line tracebacks are not assembled. Only the first line of a traceback (the timestamped header) is rerouted, and continuation lines stay in `container_logs`. Use option 1 if you need full tracebacks.

### Validation

1. Send a request to your application.
2. In Kibana **Discover**, search for `data_stream.dataset : "gunicorn.access"`.
3. Confirm `http.response.status_code`, `url.path`, and `source.ip` are populated and `error.message` is empty.

## Troubleshooting

* **No access events:** Gunicorn does not write access logs unless `accesslog`/`--access-logfile` is set.
* **`event.kind: pipeline_error` on access events:** The line does not match one of the supported layouts. Check `error.message` and your `access_log_format`.
* **Uvicorn worker ignores `access_log_format`:** This is expected. `UvicornWorker` writes its own layout, which is parsed separately and has no timestamp, so the ingest time of the line is used.
* **Tornado worker shows only errors:** Tornado logs 2xx/3xx responses at `INFO`, which is not enabled by default.
* **Duplicate tracebacks or split errors:** The error data stream joins lines that do not start with `[YYYY-MM-DD`. If you use a custom `logformat`, adjust the multiline parser.

## Performance and scaling

Parsing uses anchored grok patterns and no enrichment lookups beyond `user_agent`. Run one Elastic Agent per host and use one filestream per log file. High-traffic servers can reduce volume with the **Exclude lines** or **Processors** options.

## Reference

### Inputs used

{{ inputDocs }}

### Vendor documentation links

* [Gunicorn documentation](https://gunicorn.org/)
* [Gunicorn settings reference](https://gunicorn.org/reference/settings/), including [`access_log_format`](https://gunicorn.org/reference/settings/#access_log_format) and [`worker_class`](https://gunicorn.org/reference/settings/#worker_class)
* [Running Gunicorn with ASGI workers](https://gunicorn.org/asgi/)
* [Running Gunicorn in Docker](https://gunicorn.org/guides/docker/)

### Data streams

#### access

The `access` data stream collects Gunicorn access logs.

{{ event "access" }}

**ECS Field Reference**

{{ fields "access" }}

#### error

The `error` data stream collects Gunicorn error logs.

{{ event "error" }}

**ECS Field Reference**

{{ fields "error" }}
