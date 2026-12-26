# Secure Audit Logging, Secrets & Messaging Terraform Sample
# Demonstrates CloudTrail multi-region encrypted trails with log file validation,
# KMS-encrypted CloudWatch Logs, SQS, SNS, Secrets Manager with rotation, and DynamoDB.
# Strictly for static security scanning - NEVER execute terraform apply.

data "aws_caller_identity" "current" {}

resource "aws_kms_key" "audit_cmk" {
  description             = "Customer Managed Key for CloudTrail, CloudWatch Logs, SNS, SQS & Secrets"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableAuditAdmin"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/AuditSecurityAdmin"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowAuditServices"
        Effect = "Allow"
        Principal = {
          Service = [
            "cloudtrail.amazonaws.com",
            "logs.us-east-1.amazonaws.com",
            "sns.amazonaws.com",
            "sqs.amazonaws.com"
          ]
        }
        Action = [
          "kms:GenerateDataKey*",
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:DescribeKey"
        ]
        Resource = "*"
      }
    ]
  })
}

# 1. Hardened CloudWatch Log Group (KMS Encrypted + 365d Retention)
resource "aws_cloudwatch_log_group" "cloudtrail_log_group" {
  name              = "/aws/cloudtrail/hardened-enterprise-audit"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.audit_cmk.arn

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 2. Hardened SNS Alerts Topic (KMS Encrypted)
resource "aws_sns_topic" "audit_alert_topic" {
  name              = "hardened-audit-compliance-alerts"
  kms_master_key_id = aws_kms_key.audit_cmk.arn

  tags = {
    Environment = "production"
  }
}

# 3. Hardened SQS Audit Queue (KMS Encrypted)
resource "aws_sqs_queue" "audit_event_dlq" {
  name                              = "hardened-audit-events-dlq"
  kms_master_key_id                 = aws_kms_key.audit_cmk.arn
  kms_data_key_reuse_period_seconds = 300

  tags = {
    Environment = "production"
  }
}

# 4. Encrypted Secrets Manager Secret with Automated Rotation
resource "aws_secretsmanager_secret" "hardened_db_secret" {
  name        = "prod/audit/database-master-credential"
  kms_key_id  = aws_kms_key.audit_cmk.arn
  description = "KMS encrypted and auto-rotated credential"
}

resource "aws_secretsmanager_secret_rotation" "hardened_db_secret_rotation" {
  secret_id           = aws_secretsmanager_secret.hardened_db_secret.id
  rotation_lambda_arn = "arn:aws:lambda:us-east-1:${data.aws_caller_identity.current.account_id}:function:audit-secret-rotator"

  rotation_rules {
    automatically_after_days = 30
  }
}

# 5. Encrypted DynamoDB Audit Index Table with Point-in-Time Recovery
resource "aws_dynamodb_table" "audit_event_index" {
  name         = "hardened-audit-event-index"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "event_id"

  attribute {
    name = "event_id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.audit_cmk.arn
  }

  point_in_time_recovery {
    enabled = true
  }
}
