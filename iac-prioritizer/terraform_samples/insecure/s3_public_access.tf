# Insecure S3 Public Access Configurations
# Strictly for static security scanning - NEVER apply to live cloud infrastructure.

resource "aws_s3_bucket" "public_data_lake" {
  bucket = "company-analytics-public-data-lake-raw"

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

# Disabling public access block controls
resource "aws_s3_bucket_public_access_block" "public_data_lake" {
  bucket = aws_s3_bucket.public_data_lake.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# Overly permissive bucket policy granting open read access to the world
resource "aws_s3_bucket_policy" "public_read_policy" {
  bucket = aws_s3_bucket.public_data_lake.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicReadGetObject"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.public_data_lake.arn}/*"
      }
    ]
  })
}

# Bucket with public-read ACL
resource "aws_s3_bucket" "legacy_web_assets" {
  bucket = "company-legacy-web-assets-dev"

  tags = {
    Environment = "development"
  }
}

resource "aws_s3_bucket_acl" "legacy_web_assets_acl" {
  bucket = aws_s3_bucket.legacy_web_assets.id
  acl    = "public-read"
}
