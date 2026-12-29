# Filewall for Microsoft 365 Integration

The Filewall for Microsoft 365 integration collects the **inspection logs** of [Filewall](https://www.odi-x.com/) by ODI-X: email attachments of Exchange Online, and files of SharePoint, OneDrive and Teams that were sanitized, blocked or released.

## What you can do with it

- Alert when an antivirus engine finds malware in an email attachment or a shared file.
- Search the hash of a blocked file on endpoints.
- Audit files that an administrator released.

## Data streams

- **`email`**: Emails of Exchange Online inspected by Filewall, with the result of each attachment.
- **`file`**: Files of SharePoint, OneDrive and Teams inspected by Filewall.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Open the Filewall administration console and copy the API key.
2. Keep the default API endpoint unless Filewall gave you another one.
3. Fill in the API key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Filewall for Microsoft 365** and select it.
3. Click **Add Filewall for Microsoft 365**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An error `401` or `403` means that the API key is wrong.
- `event.kind` is `alert` only when an engine found something: the antivirus, the static analysis or the check of the file type. A file blocked by a size or type policy stays an `event`.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Email logs

Emails of Exchange Online inspected by Filewall, with the result of each attachment.

{{event "email"}}

{{fields "email"}}

### File logs

Files of SharePoint, OneDrive and Teams inspected by Filewall.

{{event "file"}}

{{fields "file"}}
