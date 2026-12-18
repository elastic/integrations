{{- generatedHeader }}
# AWS (OpenTelemetry)

## Overview

The AWS OpenTelemetry integration collects CloudWatch metrics for AWS services. Each service is its own data stream. Collection uses the [AWS CloudWatch receiver](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/awscloudwatchreceiver) from the `aws_cloudwatch_input_otel` input package, which supplies the receiver, metric discovery, the credentials extension, and CloudWatch dimension flattening.

Each data stream only points the input at its service's CloudWatch namespace and overrides the defaults that differ for that service.

The AWS OpenTelemetry content packages for EC2, Lambda, RDS, SQS, load balancers, and ECS provide dashboards, alerting rule templates, SLO templates, and anomaly detection jobs. Kibana installs each content package automatically once its data stream receives data.

## Deployment modes

- **Elastic Managed** (default): Elastic manages the collector. There is no agent infrastructure to run. Elastic Managed deployments can authenticate with [Identity Federation](#authentication), so no AWS credentials are stored in Elastic.
- **Elastic Agent**: Run the collector on your own Elastic Agent.

## Services

| Data stream | CloudWatch namespace | Period |
|---|---|---|
| EC2 | `AWS/EC2` | 5m |
| Lambda | `AWS/Lambda` | 1m |
| RDS | `AWS/RDS` | 1m |
| SQS | `AWS/SQS` | 1m |
| Load balancers (Application, Network, Classic, Gateway) | `AWS/ApplicationELB`, `AWS/NetworkELB`, `AWS/ELB`, `AWS/GatewayELB` | 1m |
| ECS | `AWS/ECS` | 1m |

Every data stream collects on a 5-minute interval, waits 5 minutes for late CloudWatch data, and caps discovery at 10,000 metrics. Statistics differ by service and are an advanced setting on that data stream.

The load balancer data stream collects all four load balancer types into `aws.elb`. Application Load Balancers are always collected. Network, Classic, and Gateway Load Balancers can each be turned off on that data stream.

To collect a CloudWatch namespace this integration does not cover, such as another AWS service or a custom application namespace, add the AWS CloudWatch (OpenTelemetry) input (`aws_cloudwatch_input_otel`) directly and set its CloudWatch Namespace.

## Requirements

| Requirement | Details |
|---|---|
| **AWS account** | An AWS identity with permission to read CloudWatch metrics (`cloudwatch:ListMetrics`, `cloudwatch:GetMetricData`). With Identity Federation, the CloudFormation template grants these permissions to the IAM role it creates. |
| **AWS region** | The region your resources run in |
| **Elastic Stack** | 9.6.0+ |
| **Input package** | `aws_cloudwatch_input_otel` (installed automatically as a dependency) |
| **Content packages** | `aws_ec2_otel`, `aws_lambda_otel`, `aws_rds_otel`, `aws_sqs_otel`, `aws_elb_metrics_otel`, `aws_ecs_otel` (installed automatically when the matching data stream receives data) |

## Configuration

| Setting | Description |
|---|---|
| Period | CloudWatch aggregation window for that service. Advanced setting on each data stream. |
| AWS Region | AWS region to query, for example `us-east-1`. Shown on the main form. Required. |
| Setup Access | How the collector authenticates to AWS: Identity Federation (Elastic Managed only), direct or temporary access keys, or an assumed role. See [Authentication](#authentication). |
| AWS Access Key ID | Access key ID. Shown on the main form. |
| AWS Secret Access Key | Secret access key. Shown on the main form. |
| AWS Session Token | Session token. Shown on the main form. Required for temporary credentials. |
| AWS Role ARN | The IAM role to assume. With Identity Federation, paste the Role ARN from the CloudFormation stack outputs. |

## Authentication

Select how the collector authenticates to AWS under **Setup Access** when you add the integration:

- **Identity Federation** (Elastic Managed only): No AWS credentials are stored in Elastic. Kibana opens a pre-filled CloudFormation template that creates an IAM role in your AWS account. The role trusts the workload identity issuer of your Elastic Cloud organization and can only be assumed by the deployment or project it was created for, and it is granted the CloudWatch read permissions listed under [Requirements](#requirements). Paste the Role ARN from the stack outputs into the integration; the Elastic Managed collector then obtains short-lived credentials for the role on every collection cycle. Identity Federation requires Elastic Agent 9.7.0 or later.
- **Direct Access Keys**: Provide an access key ID and secret access key.
- **Temporary Access Keys**: Provide an access key ID, secret access key, and session token.
- **Assume Role**: Provide a Role ARN (and optionally an External ID under the advanced settings) that the collector assumes with the credentials available on its host.

Use an identity scoped to read-only CloudWatch access wherever possible.

## Troubleshooting

### Authentication errors

1. Double-check the access key ID and secret access key.
2. If using temporary credentials, make sure the session token is set and current.
3. If assuming a role, verify the Role ARN and, if required, the External ID.
4. If using Identity Federation, confirm the CloudFormation stack was created from the link in this deployment or project. A role created for another deployment or project cannot be assumed, because its trust policy is bound to the Elastic resource that created it.
