provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = {
      environment  = var.ENVIRONMENT
      repo         = var.REPO
      branch       = var.BRANCH
      build        = var.BUILD_ID
      created_date = var.CREATED_DATE

      division = "engineering"
      org      = "obs"
      team     = "security-service-integrations"
      project  = "integrations-cisco_secure_access-package"
    }
  }
}

resource "aws_s3_bucket" "bucket" {
  bucket = "elastic-package-cisco-secure-access-web-${var.TEST_RUN_ID}"
}

resource "aws_sqs_queue" "queue" {
  name   = "elastic-package-cisco-secure-access-web-${var.TEST_RUN_ID}"
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:*:*:elastic-package-cisco-secure-access-web-${var.TEST_RUN_ID}",
      "Condition": {
        "ArnEquals": { "aws:SourceArn": "${aws_s3_bucket.bucket.arn}" }
      }
    }
  ]
}
POLICY
}

resource "aws_s3_bucket_notification" "bucket_notification" {
  bucket = aws_s3_bucket.bucket.id

  queue {
    queue_arn     = aws_sqs_queue.queue.arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = "proxylogs/"
  }
}

# Cisco Secure Access writes gzip-compressed CSV objects, for example
# proxylogs/2019-01-01/2019-01-01-00-00-e4e1.csv.gz (see Log Formats and Versioning).
# The file is headerless. Column order matches fields_names in aws-s3.yml.hbs.
resource "aws_s3_object" "web_log" {
  bucket           = aws_s3_bucket.bucket.id
  key              = "proxylogs/2019-01-01/2019-01-01-00-00-test.csv.gz"
  content_base64   = base64gzip(file("./files/test-web.csv"))
  content_encoding = "gzip"
  content_type     = "text/csv"

  depends_on = [aws_s3_bucket_notification.bucket_notification]
}

output "queue_url" {
  value = aws_sqs_queue.queue.url
}

output "bucket_arn" {
  value = aws_s3_bucket.bucket.arn
}
