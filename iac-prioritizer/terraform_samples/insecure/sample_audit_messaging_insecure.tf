# Exposed Audit Logging, Secrets & Messaging Terraform Sample
# Demonstrates KMS key without rotation/wildcard policy, unencrypted CloudTrail
# without log file validation, unencrypted Logs/SQS/SNS/Secrets/DynamoDB.
# Strictly for static security scanning - NEVER execute terraform apply.

# 1. KMS Key Without Rotation and Open Wildcard Access
resource "aws_kms_key" "exposed_audit_kms" {
  description         = "Insecure KMS key lacking rotation and scoped policy"
  enable_key_rotation = false

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "WildcardPrincipalKMS"
        Effect    = "Allow"
        Principal = "*"
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

# 2. Unencrypted CloudTrail Without Multi-Region or Log File Validation
resource "aws_cloudtrail" "exposed_audit_trail" {
  name                          = "exposed-single-region-trail"
  s3_bucket_name                = "company-unhardened-trail-bucket"
  include_global_service_events = false
  is_multi_region_trail         = false
  enable_log_file_validation    = false

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 3. Unencrypted CloudWatch Log Group with Minimal Retention
resource "aws_cloudwatch_log_group" "exposed_log_group" {
  name              = "/aws/prod/unprotected-audit-logs"
  retention_in_days = 7

  tags = {
    Environment = "production"
  }
}

# 4. Unencrypted SNS Topic & SQS Queue with Open Wildcard Policies
resource "aws_sns_topic" "exposed_alert_topic" {
  name = "exposed-prod-security-alerts"

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

resource "aws_sns_topic_policy" "exposed_topic_policy" {
  arn = aws_sns_topic.exposed_alert_topic.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicSubscribePublish"
        Effect    = "Allow"
        Principal = "*"
        Action    = ["SNS:Publish", "SNS:Subscribe"]
        Resource  = aws_sns_topic.exposed_alert_topic.arn
      }
    ]
  })
}

resource "aws_sqs_queue" "exposed_audit_queue" {
  name = "exposed-prod-audit-queue"

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

resource "aws_sqs_queue_policy" "exposed_queue_policy" {
  queue_url = aws_sqs_queue.exposed_audit_queue.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "OpenPublicSQS"
        Effect    = "Allow"
        Principal = "*"
        Action    = "SQS:*"
        Resource  = aws_sqs_queue.exposed_audit_queue.arn
      }
    ]
  })
}

# 5. Unencrypted Secrets Manager Secret Without Rotation
resource "aws_secretsmanager_secret" "exposed_db_secret" {
  name        = "prod/exposed/database-credential"
  description = "Uses default AWS managed key without rotation policy"

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 6. Unencrypted DynamoDB Table Without Point-in-Time Recovery (Development context demo)
resource "aws_dynamodb_table" "exposed_dev_cache_table" {
  name         = "dev-cache-scratch-table"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "cache_key"

  attribute {
    name = "cache_key"
    type = "S"
  }

  server_side_encryption {
    enabled = false
  }

  point_in_time_recovery {
    enabled = false
  }

  tags = {
    Environment = "development"
    DataClass   = "internal"
  }
}
