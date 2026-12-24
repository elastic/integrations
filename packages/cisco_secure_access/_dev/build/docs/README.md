{{- generatedHeader }}
# Cisco Secure Access Integration for Elastic

## Overview
The Cisco Secure Access integration for Elastic collects logs that Cisco Secure Access, Cisco's cloud-delivered Security Service Edge (SSE) platform, exports to Amazon S3. Cisco Secure Access is the successor to Cisco Umbrella SIG and DNS.

### Compatibility
This integration supports Cisco Secure Access log export to Amazon S3.

### How it works
Cisco Secure Access writes gzip-compressed CSV log files to an Amazon S3 bucket every ten minutes, in one folder per log type. Elastic Agent uses the AWS S3 input to collect logs with **S3 bucket list polling** or **Amazon SQS**. Cisco-managed buckets support only S3 bucket list polling with the access keys from Log Management; you cannot attach S3 event notifications to a Cisco-managed bucket, so SQS is not available there. Customer-owned buckets support S3 bucket list polling or SQS. Each data stream selects the objects for its log type. Elastic Agent decodes each CSV row with the AWS S3 input's CSV codec, and an ingest pipeline maps the decoded columns to ECS.

## What data does this integration collect?
The Cisco Secure Access integration collects log messages of the following types:
* `firewall`: Cloud firewall flow records with byte and packet counts, rule verdicts, and the event correlation identifier that links a flow across Secure Access services.
* `intrusion`: Intrusion Prevention System (IPS) signature detections with severity, attack classification, CVEs, and the same event correlation identifier.

### Supported use cases
Use this integration to search and alert on Cisco Secure Access security events, investigate which users, devices, or networks were involved, and correlate Cisco Secure Access logs with other security data in Elastic Security.

### Dashboards
This integration includes the following dashboards, laid out to match the Cisco Umbrella Firewall Logs and Intrusion Logs dashboards to ease migration:
* `[Logs Cisco Secure Access] Firewall Logs`: events over time, allow and block actions, bytes from the source, network direction, top request domains, and source/destination geography including blocked traffic.
* `[Logs Cisco Secure Access] Intrusion Logs`: detections over time, actions, protocol, signature messages, and source/destination geography including would-block traffic.

## What do I need to use this integration?
- A Cisco Secure Access organization and a user with the Full Admin role.
- Log export to Amazon S3 enabled, either to a Cisco-managed bucket or to a bucket in your own AWS account.
- For a Cisco-managed bucket: the access key ID, secret access key, and Data Path issued by Cisco Secure Access when using S3 bucket list polling.
- For a customer-owned bucket: AWS access key ID and secret access key (or a role ARN). For S3 bucket list polling, a bucket ARN and bucket region. For SQS, an SQS queue URL on each enabled data stream and S3 event notifications in your AWS account.

## How do I deploy this integration?

### Agent-based deployment

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html). You can install only one Elastic Agent per host.

Elastic Agent is required to read the log files from Amazon S3 and ship the data to Elastic, where the events will then be processed via the integration's ingest pipelines.


### Set up steps in Cisco Secure Access

1. In the Cisco Secure Access dashboard, go to **Admin > Log Management**.
2. Choose where logs are stored:
   - **Cisco-managed bucket**: select the **Cisco** storage option, pick a region and retention period, and save. Copy the **Access Key**, **Secret Key**, and **Data Path** (`cisco-managed-<region>/<org_folder>`). The keys are shown only once.
   - **Customer-owned bucket**: select the **Amazon** storage option, enter your bucket name, and add the bucket policy that Cisco Secure Access provides so it can write to the bucket. If you collect via SQS in Elastic, configure an `s3:ObjectCreated:*` event notification on the S3 prefix for each log type you plan to collect, with a queue in the same region (use a dedicated queue per data stream when possible). S3 bucket list polling does not require SQS or event notifications in AWS.
3. Upgrade the log schema to the current version under **Admin > Log Management > Manage**. The upgrade cannot be reversed.
4. For CSV decoding, use Cisco’s default and leave **Include Optional Log Headers in S3 Export** disabled (headerless files). If you enable optional headers in Cisco, turn on **Optional log headers in S3 export (Cisco)** in the Elastic integration so both settings match.
5. Make sure logging is enabled on your Access Policy rules (it is disabled by default).

Log files usually appear in the bucket within two hours.

#### Vendor resources
- [Manage Logging](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/manage_logging.html)
- [Log Formats and Versioning](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/log_formats_and_versioning.html)

### Configure
1. In Kibana, go to **Management > Integrations** and search for **Cisco Secure Access**.
2. Click **Add Cisco Secure Access**.
3. Choose a collection method for the AWS S3 input. Set exactly one of **Bucket ARN** (S3 bucket list polling) or **Queue URL** on each data stream (SQS). If both are set, the input does not start.
4. Leave **Optional log headers in S3 export (Cisco)** disabled unless you enabled **Include Optional Log Headers in S3 Export** in Cisco Secure Access. The integration default matches Cisco’s default (headerless CSV).
5. Configure the integration using the combination that matches your Cisco Secure Access storage and collection method:

   **Cisco-managed bucket — S3 bucket list polling** (only supported method)
   - Set **Bucket ARN** (for example `arn:aws:s3:::cisco-managed-us-west-1`), **Bucket Region** (for example `us-west-1`), **Bucket List Prefix** (the organization folder from the Data Path), **Access Key ID**, and **Secret Access Key** from Log Management.
   - Leave **Queue URL** empty on each data stream.

   **Customer-owned bucket — S3 bucket list polling**
   - Set **Bucket ARN** to your bucket, **Bucket Region**, and AWS credentials or a **Role ARN**.
   - Leave **Queue URL** empty on each data stream.
   - Adjust **Bucket List Interval** and file selectors per data stream if needed.

   **Customer-owned bucket — SQS**
   - Leave **Bucket ARN** empty.
   - Set **Queue URL** on each enabled data stream.
   - Provide AWS credentials or a **Role ARN** if the agent does not have an instance profile.

6. Save the integration and assign it to an agent policy.

Run only one Elastic Agent against a Cisco-managed bucket when using S3 bucket list polling. Cisco may suspend downloads when the same objects are retrieved repeatedly.

### Validation
1. Confirm that Cisco Secure Access shows a recent **Last Sync** time under **Admin > Log Management**.
2. In Kibana, go to **Discover** and filter on `data_stream.dataset` for each enabled data stream (for example `cisco_secure_access.firewall` or `cisco_secure_access.intrusion`).

## Troubleshooting
- No data is being collected from a Cisco-managed bucket: Cisco-managed access keys expire after 90 days. Cisco keeps writing logs, but reads fail until you regenerate the keys under **Admin > Log Management** and update the integration.
- Elastic Agent reports CSV decoding errors about the number of fields: Upgrade the log schema to the current version under **Admin > Log Management > Manage**.
- Documents with a date parsing error contain CSV column names: **Include Optional Log Headers in S3 Export** in Cisco and **Optional log headers in S3 export (Cisco)** in Fleet do not match. Use both disabled (default), or enable both.
- Bucket List Prefix returns no objects: Enter only the organization folder from the Data Path, without the bucket name or a trailing slash.
- Cisco-managed S3 suspends downloads: Cisco writes objects every ten minutes. Increase **Bucket List Interval** (the input default is 120s) so the agent lists the bucket less often.
- A data stream receives no SQS messages: Match the S3 event notification prefix to that data stream’s file selectors, and use a separate queue when multiple log types share one bucket.

## Performance and scaling
For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used
{{ inputDocs }}

### Vendor documentation links
- [Cisco Secure Access documentation](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp.html)
- [Log Formats and Versioning](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/log_formats_and_versioning.html)

### Firewall

The `firewall` data stream provides cloud firewall flow records from the Cisco Secure Access S3 export for firewall logs (`firewalllogs/`).

#### Firewall fields

{{fields "firewall"}}

### Example event

#### Firewall

{{event "firewall"}}

### Intrusion

The `intrusion` data stream provides Intrusion Prevention System detections from the Cisco Secure Access S3 export for IPS logs (`intrusionlogs/`).

#### Intrusion fields

{{fields "intrusion"}}

### Example event

#### Intrusion

{{event "intrusion"}}
