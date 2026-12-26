# Secure Storage Configurations (KMS-Managed Encryption at Rest & Protection)
# Strictly for static security scanning - NEVER apply to live cloud infrastructure.

resource "aws_kms_key" "storage_key" {
  description             = "Customer Managed Key for storage encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootKeyPermissions"
        Effect = "Allow"
        Principal = {
          AWS = "*"
        }
        Action   = "kms:*"
        Resource = "*"
      }
    ]
  })

  tags = {
    Environment = "production"
  }
}

# 1. S3 bucket with default KMS encryption, versioning, and bucket key
resource "aws_s3_bucket" "encrypted_vault" {
  bucket = "company-encrypted-audit-vault-prod"

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "vault_encryption" {
  bucket = aws_s3_bucket.encrypted_vault.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.storage_key.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "vault_versioning" {
  bucket = aws_s3_bucket.encrypted_vault.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "vault_access_block" {
  bucket = aws_s3_bucket.encrypted_vault.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# 2. EBS volume with KMS encryption enabled
resource "aws_ebs_volume" "secure_app_disk" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
  kms_key_id        = aws_kms_key.storage_key.arn

  tags = {
    Name        = "secure-app-data-volume"
    Environment = "production"
  }
}

# 3. RDS DB Instance with storage encryption, private access, and backup retention
resource "aws_db_instance" "secure_mysql_db" {
  allocated_storage                   = 20
  engine                              = "mysql"
  engine_version                      = "8.0"
  instance_class                      = "db.t3.micro"
  db_name                             = "productiondb"
  username                            = "dbadmin"
  manage_master_user_password         = true
  skip_final_snapshot                 = true
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.storage_key.arn
  publicly_accessible                 = false
  backup_retention_period             = 7
  deletion_protection                 = true
  auto_minor_version_upgrade          = true
  copy_tags_to_snapshot               = true
  iam_database_authentication_enabled = true
  multi_az                            = true
  enabled_cloudwatch_logs_exports     = ["error", "general", "slowquery"]

  tags = {
    Name        = "secure-customer-database"
    Environment = "production"
    DataClass   = "confidential"
  }
}
