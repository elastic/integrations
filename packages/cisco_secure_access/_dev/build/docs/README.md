{{- generatedHeader }}
# Cisco Secure Access Integration for Elastic

## Overview
The Cisco Secure Access integration for Elastic collects logs that Cisco Secure Access, Cisco's cloud-delivered Security Service Edge (SSE) platform, exports to Amazon S3. Cisco Secure Access is the successor to Cisco Umbrella SIG and DNS.

### Compatibility
This integration supports Cisco Secure Access log export to Amazon S3.

### How it works
Cisco Secure Access writes gzip-compressed CSV log files to an Amazon S3 bucket every ten minutes, in one folder per log type. Elastic Agent uses the AWS S3 input to collect logs with **S3 bucket list polling** or **Amazon SQS**. Cisco-managed buckets support only S3 bucket list polling with the access keys from Log Management; you cannot attach S3 event notifications to a Cisco-managed bucket, so SQS is not available there. Customer-owned buckets support S3 bucket list polling or SQS. The DNS data stream collects objects under the `dnslogs/` prefix. An ingest pipeline parses each CSV row and maps the columns to ECS.

## What data does this integration collect?
The Cisco Secure Access integration collects log messages of the following types:
* `dns`: DNS queries resolved by Cisco Secure Access, with the policy verdict (allowed or blocked), query type, response code, content categories, and the identity that made the request.

### Supported use cases
Use this integration to search and alert on Cisco Secure Access security events, investigate which users, devices, or networks were involved, and correlate Cisco Secure Access logs with other security data in Elastic Security.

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
   - **Customer-owned bucket**: select the **Amazon** storage option, enter your bucket name, and add the bucket policy that Cisco Secure Access provides so it can write to the bucket. If you collect via SQS in Elastic, configure an `s3:ObjectCreated:*` event notification on the `dnslogs/` prefix, with a queue in the same region. S3 bucket list polling does not require SQS or event notifications in AWS.
3. The integration parses DNS logs from the default schema (16 columns, v10 through v16) and the current schema (17 columns, v17 and later, including **Log Type**). Upgrading the log schema under **Admin > Log Management > Manage** is optional. An upgrade cannot be reversed.
4. **Include Optional Log Headers in S3 Export** can stay disabled (Cisco’s default) or be enabled. The integration skips a header row.
5. Make sure logging is enabled on your Access Policy rules (it is disabled by default).

Log files usually appear in the bucket within two hours.

#### Vendor resources
- [Manage Logging](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/manage_logging.html)
- [Log Formats and Versioning](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/log_formats_and_versioning.html)

### Configure
1. In Kibana, go to **Management > Integrations** and search for **Cisco Secure Access**.
2. Click **Add Cisco Secure Access**.
3. Choose a collection method for the AWS S3 input. Set exactly one of **[S3] Bucket ARN** (S3 bucket list polling) or **[SQS] Queue URL** on each data stream (SQS). If both are set, the input does not start.
4. Configure the integration using the combination that matches your Cisco Secure Access storage and collection method:

   **Cisco-managed bucket — S3 bucket list polling** (only supported method)
   - Set **[S3] Bucket ARN** (for example `arn:aws:s3:::cisco-managed-us-west-1`), **[S3] Bucket Region** (for example `us-west-1`), **Access Key ID**, and **Secret Access Key** from Log Management.
   - On the DNS data stream, set **[S3] Bucket List Prefix** to the organization folder from the Data Path followed by `/dnslogs`, for example `1234567_0123456789abcdef0123456789abcdef01234567/dnslogs`.
   - Leave **[SQS] Queue URL** empty.

   **Customer-owned bucket — S3 bucket list polling**
   - Set **[S3] Bucket ARN** to your bucket, **[S3] Bucket Region**, and AWS credentials or a **Role ARN**.
   - Leave **[SQS] Queue URL** empty and leave **[S3] Bucket List Prefix** at its default, `dnslogs`.
   - Adjust **[S3] Bucket List Interval** if needed.

   **Customer-owned bucket — SQS**
   - Leave **[S3] Bucket ARN** empty.
   - Set **[SQS] Queue URL** on the DNS data stream. **[S3] Bucket List Prefix** is not used. The default file selector still accepts only object keys under `dnslogs/`.
   - Provide AWS credentials or a **Role ARN** if the agent does not have an instance profile.

5. Save the integration and assign it to an agent policy.

Run only one Elastic Agent against a Cisco-managed bucket when using S3 bucket list polling. Cisco may suspend downloads when the same objects are retrieved repeatedly.

### Validation
1. Confirm that Cisco Secure Access shows a recent **Last Sync** time under **Admin > Log Management**.
2. In Kibana, go to **Discover** and filter on `data_stream.dataset` for each enabled data stream (for example `cisco_secure_access.dns`).

## Troubleshooting
- No data is being collected from a Cisco-managed bucket: Cisco-managed access keys expire after 90 days. Cisco keeps writing logs, but reads fail until you regenerate the keys under **Admin > Log Management** and update the integration.
- DNS rows are missing after a schema upgrade or after enabling optional log headers: the integration accepts both 16-column DNS rows (v10 through v16) and 17-column rows (v17 and later) and skips a header row. Confirm logging is enabled on the Access Policy rules.
- **[S3] Bucket List Prefix** returns no objects: On the DNS data stream, use `dnslogs` for a customer-owned bucket. For Cisco-managed S3, use the organization folder from the Data Path followed by `/dnslogs`, with no leading or trailing slash and without the bucket name.
- Cisco-managed S3 suspends downloads: Cisco writes objects every ten minutes. Increase **[S3] Bucket List Interval** (the input default is 120s) so the agent lists the bucket less often.
- The DNS data stream receives no SQS messages: Set the S3 event notification prefix to `dnslogs/` and point **[SQS] Queue URL** at that queue. The default file selector ignores object keys outside `dnslogs/`.

## Performance and scaling
For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used
{{ inputDocs }}

### Vendor documentation links
- [Cisco Secure Access documentation](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp.html)
- [Log Formats and Versioning](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/log_formats_and_versioning.html)

### Dns

The `dns` data stream provides DNS query events from the Cisco Secure Access S3 export for DNS logs.

#### Dns fields

{{fields "dns"}}

### Example event

#### Dns

{{event "dns"}}
