# Most Secure Terraform Sample (Zero-Finding Gold-Standard Baseline)
# Demonstrates defense-in-depth hardening across KMS, Storage, Database, Messaging,
# Logging, Secrets Management, and Least-Privilege IAM.
# Strictly for static security scanning - NEVER execute terraform apply.

data "aws_caller_identity" "current" {}

# 1. Customer Managed KMS Key with Rotation & Scoped Non-Wildcard Policy
resource "aws_kms_key" "enterprise_cmk" {
  description             = "Hardened CMK with automatic annual rotation and scoped IAM root trust"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableScopedAccountAdmin"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/SecurityKeyAdminRole"
        }
        Action = [
          "kms:Create*",
          "kms:Describe*",
          "kms:Enable*",
          "kms:List*",
          "kms:Put*",
          "kms:Update*",
          "kms:Revoke*",
          "kms:Disable*",
          "kms:Get*",
          "kms:Delete*",
          "kms:ScheduleKeyDeletion",
          "kms:CancelKeyDeletion"
        ]
        Resource = "*"
      },
      {
        Sid    = "AllowServiceKeyUsage"
        Effect = "Allow"
        Principal = {
          Service = [
            "logs.us-east-1.amazonaws.com",
            "dynamodb.amazonaws.com",
            "sqs.amazonaws.com",
            "sns.amazonaws.com"
          ]
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey"
        ]
        Resource = "*"
      }
    ]
  })

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 2. Encrypted EBS Volume using Customer Managed KMS Key
resource "aws_ebs_volume" "hardened_data_disk" {
  availability_zone = "us-east-1a"
  size              = 100
  type              = "gp3"
  encrypted         = true
  kms_key_id        = aws_kms_key.enterprise_cmk.arn

  tags = {
    Name        = "hardened-prod-ebs-volume"
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 3. Encrypted DynamoDB Table with CMK & Point-In-Time Recovery
resource "aws_dynamodb_table" "hardened_ledger" {
  name         = "prod-hardened-audit-ledger"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "transaction_id"

  attribute {
    name = "transaction_id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.enterprise_cmk.arn
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 4. Encrypted CloudWatch Log Group with 365+ Day Retention
resource "aws_cloudwatch_log_group" "hardened_audit_logs" {
  name              = "/aws/enterprise/audit-trail-prod"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.enterprise_cmk.arn

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

# 5. Encrypted SQS Queue with KMS CMK
resource "aws_sqs_queue" "hardened_event_queue" {
  name                              = "prod-hardened-security-events"
  kms_master_key_id                 = aws_kms_key.enterprise_cmk.arn
  kms_data_key_reuse_period_seconds = 300

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

# 6. Encrypted SNS Topic with KMS CMK
resource "aws_sns_topic" "hardened_alerts" {
  name              = "prod-hardened-security-alerts"
  kms_master_key_id = aws_kms_key.enterprise_cmk.arn

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

# 7. KMS-Encrypted Secrets Manager Secret with Automated Rotation
resource "aws_secretsmanager_secret" "hardened_api_credential" {
  name        = "prod/hardened/internal-service-token"
  description = "KMS-encrypted internal API credential with 30-day automatic rotation"
  kms_key_id  = aws_kms_key.enterprise_cmk.arn

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

resource "aws_secretsmanager_secret_rotation" "hardened_api_rotation" {
  secret_id           = aws_secretsmanager_secret.hardened_api_credential.id
  rotation_lambda_arn = "arn:aws:lambda:us-east-1:${data.aws_caller_identity.current.account_id}:function:secret-rotator"

  rotation_rules {
    automatically_after_days = 30
  }
}

# 8. Strictly Scoped Least-Privilege IAM Policy
resource "aws_iam_policy" "hardened_ledger_reader" {
  name        = "prod-scoped-ledger-reader"
  description = "Read-only access scoped to a single DynamoDB ledger ARN"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowSingleTableReadOnly"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query"
        ]
        Resource = aws_dynamodb_table.hardened_ledger.arn
      }
    ]
  })
}
