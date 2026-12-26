# Insecure IAM Configurations (Excessive & Wildcard Permissions)
# Strictly for static security scanning - NEVER apply to live cloud infrastructure.

# 1. IAM Policy with full administrative wildcard permissions ("*" action on "*" resource)
resource "aws_iam_policy" "admin_wildcard_policy" {
  name        = "insecure-admin-wildcard-access"
  description = "Grants unrestricted administrative access to all AWS resources"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowFullAdminAccess"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# 2. IAM Policy with overly broad service wildcard actions across all resources
resource "aws_iam_policy" "s3_full_wildcard_policy" {
  name        = "insecure-s3-wildcard-access"
  description = "Allows all S3 actions across all S3 buckets"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowAllS3Actions"
        Effect   = "Allow"
        Action   = [
          "s3:*"
        ]
        Resource = "*"
      }
    ]
  })
}

# 3. IAM Role with broad EC2 assume-role trust policy and attached wildcard policy
resource "aws_iam_role" "insecure_app_role" {
  name = "insecure-application-ec2-role"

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

resource "aws_iam_role_policy_attachment" "attach_admin" {
  role       = aws_iam_role.insecure_app_role.name
  policy_arn = aws_iam_policy.admin_wildcard_policy.arn
}
