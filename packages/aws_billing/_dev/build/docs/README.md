# AWS CUR 2.0 Billing

## Overview

[Amazon Cost and Usage Reports (CUR)](https://docs.aws.amazon.com/cur/latest/userguide/what-is-cur.html) provide the most detailed information available about your AWS costs and usage. CUR 2.0 enhances this reporting format with greater structure and compatibility for analytics.

The **AWS CUR 2.0 Billing integration** allows you to seamlessly collect and ingest Cost and Usage Report (CUR) version 2.0 data exported to an Amazon S3 bucket, using the Elastic Agent. This enables you to monitor, analyze, and visualize AWS billing data with the power of the Elastic Stack.

This integration is designed specifically to support standard CUR 2.0 exports with predefined configuration requirements.

> **IMPORTANT:** The integration currently supports only CUR 2.0 reports **without** resource IDs and **split cost allocation data**, and requires a very specific configuration of the CUR export.

### Compatibility

This integration supports CUR 2.0 reports only with the specified configurations. If your report includes resource IDs or split allocation data, the integration **will not work**.

## What data does this integration collect?

This integration collects data into a single stream:

* `billing`: Contains all metrics from your CUR 2.0 billing reports.

## What do I need to use this integration?

You need Elasticsearch for storing and searching your data and Kibana for
visualizing and managing it. You can use our hosted Elasticsearch Service on
Elastic Cloud, which is recommended, or self-manage the Elastic Stack on your
own hardware.

Before using any AWS integration you will need:

* **AWS Credentials** to connect with your AWS account.
* **AWS Permissions** to make sure the user you're using to connect has permission to share the relevant data.

For more details about these requirements, refer to the [AWS integration documentation](https://docs.elastic.co/integrations/aws#requirements).

To collect AWS CUR reports, you would need specific AWS permissions to access the necessary data. Here's a list of permissions required for an IAM user to collect AWS CUR metrics:

- `s3:GetObject`
- `s3:ListBucket`

### AWS Cost and Usage Report (CUR) Export

To use this integration, you must create a **standard CUR 2.0 data export** in AWS. This will automatically create an S3 bucket if one does not already exist.

#### Required CUR Export Configuration

When creating your CUR export, the following **configuration is required** for compatibility:

* **Compression type and file format**: `gzip - text/csv`
* **File versioning**: `Overwrite existing data export file`
* **Additional export content**:

  * **Include resource IDs**: ❌ Disabled
  * **Split cost allocation data**: ❌ Disabled
  * **Include all available columns (113 total)**: ✅ Default
* **S3 bucket**: Must exist and be accessible by the Elastic Agent.

You can follow AWS documentation for setup:
🔗 [Creating Cost and Usage Reports in AWS](https://docs.aws.amazon.com/cur/latest/userguide/cur-create.html)

#### S3 Bucket Configuration

* Ensure the **S3 bucket used for the CUR export is accessible** via the credentials provided to the Elastic Agent.
* The integration requires **ListBucket** permission on the bucket.

### Minimum Bucket Polling Interval: **24 Hours**

CUR 2.0 reports are cumulative, meaning they are overwritten daily with the full billing data. Therefore, **setting the bucket polling interval to less than 24 hours will result in duplicate ingestion** of the same data.

> ✅ **REQUIRED:** Set the **S3 polling interval** to **at least 24 hours** to avoid duplicating report ingestion.

Learn more:
🔗 [Understanding CUR Overwrite Behavior](https://docs.aws.amazon.com/cur/latest/userguide/what-is-data-exports.html)

### Elastic Agent

* You must install and configure [Elastic Agent](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html) to collect and ship data from the S3 bucket.
* Only one Elastic Agent should be installed per host.

## Setup

1. In AWS, [create a CUR 2.0 export](https://docs.aws.amazon.com/cur/latest/userguide/cur-create.html) with the required settings.
2. Ensure the report is stored in a reachable S3 bucket with proper permissions.
3. Configure this integration in Elastic using the required AWS credentials or role.
4. Set the S3 polling interval to **24h** (minimum).
5. Monitor the `billing` data stream in Kibana for insights and visualizations.

## Upgrading

The integration uses a continuous transform to aggregate raw CUR line items into a deduplicated destination index. When the transform schema changes between versions, a new destination index is created and the `aws_billing.cur_latest` alias is moved to it. Because the transform only processes data ingested in the last 24 hours, **historical billing months will not appear in the new index automatically**.

To preserve historical data after an upgrade, run a reindex from the previous destination index into the new one.

To identify the previous and current destination indices, check the transform's source and destination settings before and after the upgrade. Then run a reindex:

```
POST _reindex
{
  "conflicts": "proceed",
  "source": { "index": "aws_billing.cur-<previous_version>" },
  "dest": { "index": "aws_billing.cur-<current_version>", "op_type": "create" }
}
```

Replace `<previous_version>` and `<current_version>` with the actual index suffixes. For 0.2.1 → 0.2.2 use `v1` and `v2`. For 0.2.2 → 0.2.3 use `v2` and `v3`. Use `"op_type": "create"` to avoid overwriting records that the transform has already populated. The `"conflicts": "proceed"` setting ensures the reindex completes even if some documents already exist in the destination.

> **⚠️ Important:** If the upgrade changes the transform's `group_by` keys (e.g. adding a new grouping field), the document `_id` format changes between versions. In this case, `op_type: create` will **not** deduplicate — old aggregates (with the old `_id` format) and new aggregates (with the new `_id` format) will coexist, potentially double-counting costs. When grouping keys change, instead of reindexing, either:
>
> 1. **Wait for the transform to rebuild** from the raw CUR data (ensure the source data covers the full billing history), or
> 2. **Delete the old destination index** after verifying the transform has fully populated the new one.

## Metrics

### CUR Metrics

AWS CUR contains all metrics from your CUR 2.0 billing reports.

{{event "cur"}}
{{fields "cur"}}