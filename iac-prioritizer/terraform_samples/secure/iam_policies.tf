# Secure IAM Configurations (Scoped Least-Privilege Permissions)
# Strictly for static security scanning - NEVER apply to live cloud infrastructure.

# 1. Scoped S3 read-only policy strictly restricted to specific bucket and object ARNs
resource "aws_iam_policy" "scoped_s3_reader" {
  name        = "scoped-analytics-s3-reader"
  description = "Grants read-only access strictly to analytics bucket objects"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowBucketListing"
        Effect = "Allow"
        Action = [
          "s3:ListBucket",
          "s3:GetBucketLocation"
        ]
        Resource = "arn:aws:s3:::company-analytics-data-prod"
      },
      {
        Sid    = "AllowObjectRetrieval"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:GetObjectVersion"
        ]
        Resource = "arn:aws:s3:::company-analytics-data-prod/*"
      }
    ]
  })
}

# 2. Hardened IAM Role with explicit trust relationship
resource "aws_iam_role" "secure_analytics_role" {
  name = "secure-analytics-ec2-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
      }
    ]
  })

  tags = {
    Environment = "production"
  }
}

resource "aws_iam_role_policy_attachment" "attach_scoped_reader" {
  role       = aws_iam_role.secure_analytics_role.name
  policy_arn = aws_iam_policy.scoped_s3_reader.arn
}
