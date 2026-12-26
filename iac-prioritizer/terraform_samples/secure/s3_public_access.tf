# Secure S3 Public Access Configurations
# Strictly for static security scanning - NEVER apply to live cloud infrastructure.

resource "aws_s3_bucket" "hardened_storage" {
  bucket = "company-secure-records-bucket-prod"

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

# Ensure Server-Side Encryption
resource "aws_s3_bucket_server_side_encryption_configuration" "hardened_storage_crypto" {
  bucket = aws_s3_bucket.hardened_storage.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

# Ensure Versioning
resource "aws_s3_bucket_versioning" "hardened_storage_versioning" {
  bucket = aws_s3_bucket.hardened_storage.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Enforce all 4 Public Access Block controls
resource "aws_s3_bucket_public_access_block" "hardened_storage" {
  bucket = aws_s3_bucket.hardened_storage.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Enforce Object Ownership (disabling ACLs in favor of IAM & bucket policies)
resource "aws_s3_bucket_ownership_controls" "hardened_storage" {
  bucket = aws_s3_bucket.hardened_storage.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Explicit bucket policy denying non-TLS / unencrypted in-transit connections
resource "aws_s3_bucket_policy" "enforce_tls" {
  bucket = aws_s3_bucket.hardened_storage.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnforceTLSRequestsOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.hardened_storage.arn,
          "${aws_s3_bucket.hardened_storage.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}
