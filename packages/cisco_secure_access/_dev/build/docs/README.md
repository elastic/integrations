{{- generatedHeader }}
# Cisco Secure Access Integration for Elastic

## Overview
The Cisco Secure Access integration for Elastic collects logs that Cisco Secure Access, Cisco's cloud-delivered Security Service Edge (SSE) platform, exports to Amazon S3. Cisco Secure Access is the successor to Cisco Umbrella SIG and DNS.

### Compatibility
This integration supports Cisco Secure Access log export to Amazon S3.

### How it works
Cisco Secure Access writes gzip-compressed CSV log files to an Amazon S3 bucket every ten minutes, in one folder per log type. Elastic Agent uses the AWS S3 input to collect logs with **S3 bucket list polling** or **Amazon SQS**. Cisco-managed buckets support only S3 bucket list polling with the access keys from Log Management; you cannot attach S3 event notifications to a Cisco-managed bucket, so SQS is not available there. Customer-owned buckets support S3 bucket list polling or SQS. The web data stream lists the `proxylogs` prefix or, for SQS, uses a dedicated queue whose S3 notification is filtered to that prefix. Elastic Agent decodes each CSV row with the AWS S3 input's CSV codec, and an ingest pipeline maps the decoded columns to ECS.

## What data does this integration collect?
The Cisco Secure Access integration collects log messages of the following types:
* `web`: Secure Web Gateway HTTP transactions, with the requested URL, verdict, identities, file inspection, and remote browser isolation details.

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
   - **Customer-owned bucket**: select the **Amazon** storage option, enter your bucket name, and add the bucket policy that Cisco Secure Access provides so it can write to the bucket. If you collect via SQS in Elastic, configure an `s3:ObjectCreated:*` event notification on the S3 prefix for each log type you plan to collect, with a queue in the same region (use a dedicated queue per data stream when possible). S3 bucket list polling does not require SQS or event notifications in AWS.
3. Upgrade the log schema to the current version under **Admin > Log Management > Manage**. The upgrade cannot be reversed.
4. For CSV decoding, use Cisco’s default and leave **Include Optional Log Headers in S3 Export** disabled (headerless files). If you enable optional headers in Cisco, turn on **Optional log headers in S3 export (Cisco)** in the Elastic integration so both settings match.
5. Make sure logging is enabled on your Access Policy rules (it is disabled by default).

Log files usually appear in the bucket within two hours.

#### Vendor resources
- [Manage Logging](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/manage_logging.html)
- [Log Formats and Versioning](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/log_formats_and_versioning.html)

### Set up steps in Kibana
1. In Kibana, go to **Management > Integrations** and search for **Cisco Secure Access**.
2. Click **Add Cisco Secure Access**.
3. Choose a collection method for the AWS S3 input. Set exactly one of **Bucket ARN** (S3 bucket list polling) or **Queue URL** on each data stream (SQS). If both are set, the input does not start.
4. Leave **Optional log headers in S3 export (Cisco)** disabled unless you enabled **Include Optional Log Headers in S3 Export** in Cisco Secure Access. The integration default matches Cisco’s default (headerless CSV).
5. Configure the integration using the combination that matches your Cisco Secure Access storage and collection method:

   **Cisco-managed bucket — S3 bucket list polling** (only supported method)
   - Set **Bucket ARN** (for example `arn:aws:s3:::cisco-managed-us-west-1`), **Bucket Region** (for example `us-west-1`), **Access Key ID**, and **Secret Access Key** from Log Management.
   - On the web data stream, set **Bucket List Prefix** to `<organization_folder>/proxylogs`, for example `1234567_0123456789abcdef0123456789abcdef01234567/proxylogs`. The organization folder is the Data Path after the bucket name.
   - Leave **Queue URL** empty.

   **Customer-owned bucket — S3 bucket list polling**
   - Set **Bucket ARN** to your bucket, **Bucket Region**, and AWS credentials or a **Role ARN**.
   - Leave **Queue URL** empty. Keep the default **Bucket List Prefix** (`proxylogs`) unless your objects use a different folder.
   - Adjust **Bucket List Interval** if needed.

   **Customer-owned bucket — SQS**
   - Leave **Bucket ARN** empty.
   - On the bucket, add an `s3:ObjectCreated:*` notification with prefix `proxylogs/` pointing at its own queue.
   - Set **Queue URL** on the web data stream to that queue.
   - Provide AWS credentials or a **Role ARN** if the agent does not have an instance profile.

6. Save the integration and assign it to an agent policy.

Run only one Elastic Agent against a Cisco-managed bucket when using S3 bucket list polling. Cisco may suspend downloads when the same objects are retrieved repeatedly.

### Validation
1. Confirm that Cisco Secure Access shows a recent **Last Sync** time under **Admin > Log Management**.
2. In Kibana, go to **Discover** and filter on `data_stream.dataset` for each enabled data stream (for example `cisco_secure_access.web`).

## Troubleshooting
- No data is being collected from a Cisco-managed bucket: Cisco-managed access keys expire after 90 days. Cisco keeps writing logs, but reads fail until you regenerate the keys under **Admin > Log Management** and update the integration.
- Elastic Agent reports CSV decoding errors about the number of fields: Upgrade the log schema to the current version under **Admin > Log Management > Manage**.
- Documents with a date parsing error contain CSV column names: **Include Optional Log Headers in S3 Export** in Cisco and **Optional log headers in S3 export (Cisco)** in Fleet do not match. Use both disabled (default), or enable both.
- Bucket List Prefix returns no objects: Include the log-type folder. For Cisco-managed S3 use `<organization_folder>/proxylogs`, without the bucket name or a trailing slash.
- Cisco-managed S3 suspends downloads: Cisco writes objects every ten minutes. Increase **Bucket List Interval** (the input default is 120s) so the agent lists the bucket less often.
- The web data stream receives no SQS messages: Use a dedicated queue and match the S3 event notification prefix (`proxylogs/`) to that queue.

## Performance and scaling
For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used
{{ inputDocs }}

### Vendor documentation links
- [Cisco Secure Access documentation](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp.html)
- [Log Formats and Versioning](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/logging-intro/log_formats_and_versioning.html)

### Data streams

#### Web

The `web` data stream provides Secure Web Gateway proxy transactions from the Cisco Secure Access S3 export for proxy logs (`proxylogs/`).

{{ event "web" }}

##### Web fields

{{ fields "web" }}
