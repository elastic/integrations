# HAProxy Integration

This integration periodically fetches logs and metrics from [HAProxy](https://www.haproxy.org/) servers.

The Integration can collect metrics in two datastreams from HAProxy: `info` and `stat`. The data collection protocol is selected by the scheme of the `hosts` setting:

* `tcp://` or `unix://`: the integration connects to the HAProxy stats socket (for example `tcp://127.0.0.1:14567`). Both `info` and `stat` are available.
* `http://` or `https://`: the integration reads the HAProxy stats page (for example `http://127.0.0.1:14567/stats`). Only `stat` is available, because the stats page doesn't expose the `info` data. When using the stats page, disable the `info` data stream in the integration policy.

To collect `info` metrics, configure `hosts` with a TCP or Unix socket address, and enable the stats socket in HAProxy, for example `stats socket ipv4@127.0.0.1:14567` in the `global` section. For more information, refer to the [HAProxy module](https://www.elastic.co/docs/reference/beats/metricbeat/metricbeat-module-haproxy).

## Compatibility

The `log` dataset was tested with logs from HAProxy `1.8`, `1.9` and `2.0`, `2.6`, `3.2` running on a Debian. It is not available on Windows. 
The integration supports the following default log patterns:
* [Default log format](https://cbonte.github.io/haproxy-dconv/2.6/configuration.html#8.2.1)
* [TCP log format](https://cbonte.github.io/haproxy-dconv/2.6/configuration.html#8.2.2)
* [HTTP log format](https://cbonte.github.io/haproxy-dconv/2.6/configuration.html#8.2.3)
* [HTTPS log format](https://cbonte.github.io/haproxy-dconv/2.6/configuration.html#8.2.4)
* [Error log format](https://cbonte.github.io/haproxy-dconv/2.6/configuration.html#8.2.5)

The `info` and `stat` datasets were tested with HAProxy versions from `1.6`, `1.7`, `1.8` to `3.2`.

## Troubleshooting

If `source.address` is shown conflicted under ``metrics-*`` data view, then this issue can be solved by [reindexing](https://www.elastic.co/guide/en/elasticsearch/reference/current/tsds-reindex.html) the `stat` data stream indices.

## Logs

### log

The `log` dataset collects the HAProxy application logs.

{{event "log"}}

**ECS Field Reference**

Refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "log"}}


## Metrics

### info

The HAProxy `info` dataset collects general information about HAProxy processes.

{{event "info"}}

The fields reported are:

**ECS Field Reference**

Refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "info"}}

### stat

The HAProxy `stat` metricset collects stat fields from HAProxy processes.

See section "9.1. CSV format" of the official [HAProxy Management Guide](http://www.haproxy.org/download/2.0/doc/management.txt) for a full list of stat fields.

{{event "stat"}}

The fields reported are:

**ECS Field Reference**

Refer to the following [document](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) for detailed information on ECS fields.

{{fields "stat"}}
