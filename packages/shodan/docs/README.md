# Shodan Integration

The Shodan integration shows what the internet sees of your public IP addresses: open ports, product and version
banners, and vulnerabilities that Shodan associates with them, from the [Shodan host API](https://developer.shodan.io/api).
Each interval takes a snapshot (`event.kind: state`) with one document per exposed service.

## What you can do with it

- See which services and versions of your public IP addresses are exposed on the internet.
- Track vulnerabilities Shodan associates with your exposed services.
- Detect newly opened ports between two snapshots.

## Data streams

- **`host`**: One document per service Shodan found on each configured IP address.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Copy your API key from https://account.shodan.io.
2. List your public IP addresses in **IP addresses** (one per line). Host lookups do not consume query credits.
3. The Shodan API only accepts the key as a query parameter: keep **Enable request tracing** off outside debugging, since traces contain request URLs.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Shodan** and select it.
3. Click **Add Shodan**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Host exposure

One document per service Shodan found on each configured IP address.

An example event for `host` looks as following:

```json
{
    "@timestamp": "2026-12-01T05:44:23.123Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "shodan.host",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "snapshot": false,
        "version": "9.1.0"
    },
    "event": {
        "category": [
            "network",
            "vulnerability"
        ],
        "dataset": "shodan.host",
        "kind": "state",
        "module": "shodan",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "203.0.113.10:443/tcp OpenVPN Access Server 2.12.1",
    "network": {
        "transport": "tcp"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ]
    },
    "server": {
        "as": {
            "number": 64500,
            "organization": {
                "name": "Example Corp"
            }
        },
        "geo": {
            "city_name": "Paris",
            "country_iso_code": "FR"
        },
        "ip": "203.0.113.10",
        "port": 443
    },
    "service": {
        "name": "https"
    },
    "shodan": {
        "host": {
            "asn": "AS64500",
            "city": "Paris",
            "country_code": "FR",
            "cpe23": [
                "cpe:2.3:a:openvpn:openvpn_access_server:2.12.1"
            ],
            "host_vulns": [
                "CVE-2026-0001"
            ],
            "hostnames": [
                "vpn.example.com"
            ],
            "ip": "203.0.113.10",
            "isp": "Example Telecom",
            "last_update": "2026-12-01T05:44:23.123456",
            "module": "https",
            "org": "Example Corp",
            "port": 443,
            "product": "OpenVPN Access Server",
            "timestamp": "2026-12-01T05:44:23.123456",
            "transport": "tcp",
            "version": "2.12.1",
            "vulns": [
                "CVE-2026-0001"
            ]
        }
    },
    "tags": [
        "forwarded",
        "shodan-host"
    ],
    "vulnerability": {
        "id": [
            "CVE-2026-0001"
        ]
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| shodan.host.asn | Asn as reported by Shodan. | keyword |
| shodan.host.city | City as reported by Shodan. | keyword |
| shodan.host.country_code | Country code as reported by Shodan. | keyword |
| shodan.host.cpe23 | Cpe23 as reported by Shodan. | keyword |
| shodan.host.host_vulns | Host vulns as reported by Shodan. | keyword |
| shodan.host.hostnames | Hostnames as reported by Shodan. | keyword |
| shodan.host.ip | Ip as reported by Shodan. | keyword |
| shodan.host.isp | Isp as reported by Shodan. | keyword |
| shodan.host.last_update | Last update as reported by Shodan. | keyword |
| shodan.host.module | Module as reported by Shodan. | keyword |
| shodan.host.org | Org as reported by Shodan. | keyword |
| shodan.host.port | Port as reported by Shodan. | long |
| shodan.host.product | Product as reported by Shodan. | keyword |
| shodan.host.timestamp | Timestamp as reported by Shodan. | date |
| shodan.host.transport | Transport as reported by Shodan. | keyword |
| shodan.host.version | Version as reported by Shodan. | keyword |
| shodan.host.vulns | Vulns as reported by Shodan. | keyword |

