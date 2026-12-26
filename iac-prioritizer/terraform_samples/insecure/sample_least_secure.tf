# Least Secure Terraform Sample (Worst-Case Multi-Domain Exposure Showcase)
# Intentionally combines critical misconfigurations across S3, RDS, EC2, EBS,
# Security Groups, IAM, KMS, DynamoDB, Messaging, and Audit Logging.
# Strictly for static security scanning - NEVER execute terraform apply.

# 1. Production S3 Data Lake with Public Access, Missing Encryption, and Open Bucket Policy
resource "aws_s3_bucket" "worstcase_prod_lake" {
  bucket = "prod-critical-customer-pii-lake-exposed"

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

resource "aws_s3_bucket_public_access_block" "worstcase_prod_lake_pab" {
  bucket = aws_s3_bucket.worstcase_prod_lake.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_acl" "worstcase_prod_lake_acl" {
  bucket = aws_s3_bucket.worstcase_prod_lake.id
  acl    = "public-read-write"
}

resource "aws_s3_bucket_policy" "worstcase_prod_lake_policy" {
  bucket = aws_s3_bucket.worstcase_prod_lake.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicWildcardReadAll"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:*"
        Resource  = "${aws_s3_bucket.worstcase_prod_lake.arn}/*"
      }
    ]
  })
}

# 2. Sandbox Scratch Bucket (Demonstrates AI Demotion vs Production Lake Above)
resource "aws_s3_bucket" "worstcase_sandbox_scratch" {
  bucket = "sandbox-temporary-public-assets"

  tags = {
    Environment = "sandbox"
    DataClass   = "public"
  }
}

resource "aws_s3_bucket_acl" "worstcase_sandbox_scratch_acl" {
  bucket = aws_s3_bucket.worstcase_sandbox_scratch.id
  acl    = "public-read"
}

# 3. Unencrypted, Publicly Accessible Production RDS Database Without Backups or Deletion Protection
resource "aws_db_instance" "worstcase_payment_db" {
  allocated_storage                   = 50
  engine                              = "mysql"
  engine_version                      = "8.0"
  instance_class                      = "db.t3.medium"
  db_name                             = "payment_records"
  username                            = "admin_user"
  password                            = "PlaceholderDemoPasswordNotReal"
  skip_final_snapshot                 = true
  storage_encrypted                   = false
  publicly_accessible                 = true
  backup_retention_period             = 0
  deletion_protection                 = false
  auto_minor_version_upgrade          = false
  iam_database_authentication_enabled = false
  multi_az                            = false

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 4. Unencrypted Production EBS Volume
resource "aws_ebs_volume" "worstcase_prod_disk" {
  availability_zone = "us-east-1a"
  size              = 200
  encrypted         = false

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 5. Production Security Group Allowing All Ingress/Egress & Admin Ports (SSH/RDP/MySQL) from 0.0.0.0/0
resource "aws_security_group" "worstcase_prod_open_sg" {
  name        = "worstcase-prod-open-all"
  description = "Exposes all ports and database ports to 0.0.0.0/0"
  vpc_id      = "vpc-00000000000000001"

  ingress {
    description = "Open all traffic from anywhere"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Open SSH from internet"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Open RDP from internet"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Open all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

# 6. Development Testing Security Group (Demonstrates AI Demotion vs Production SG)
resource "aws_security_group" "worstcase_dev_test_sg" {
  name        = "worstcase-dev-open-http"
  description = "Development testing ingress open to internet"
  vpc_id      = "vpc-00000000000000002"

  ingress {
    description = "Open HTTP in dev"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Environment = "development"
    DataClass   = "public"
  }
}

# 7. Wildcard Root Administrative IAM Policy
resource "aws_iam_policy" "worstcase_root_admin" {
  name        = "worstcase-unrestricted-admin-policy"
  description = "Grants full *:* permissions across all AWS accounts/resources"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "FullWildcardAdmin"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# 8. Exposed EC2 Bastion Instance (Public IP, IMDSv1 Enabled, Unencrypted EBS, No Monitoring)
resource "aws_instance" "worstcase_prod_bastion" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.micro"
  vpc_security_group_ids      = [aws_security_group.worstcase_prod_open_sg.id]
  associate_public_ip_address = true
  ebs_optimized               = false
  monitoring                  = false

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional" # Vulnerable IMDSv1 allowed
  }

  root_block_device {
    encrypted   = false
    volume_size = 50
  }

  tags = {
    Environment = "production"
    DataClass   = "confidential"
  }
}

# 9. KMS Key Without Rotation and Wildcard Principal
resource "aws_kms_key" "worstcase_open_kms" {
  description         = "Insecure KMS key without rotation and open to any principal"
  enable_key_rotation = false

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowAnyPrincipalKMS"
        Effect    = "Allow"
        Principal = "*"
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

# 10. Unencrypted DynamoDB Table Without Point-in-Time Recovery
resource "aws_dynamodb_table" "worstcase_unencrypted_table" {
  name         = "prod-unencrypted-pii-records"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "record_id"

  attribute {
    name = "record_id"
    type = "S"
  }

  server_side_encryption {
    enabled = false
  }

  point_in_time_recovery {
    enabled = false
  }
}

# 11. Unencrypted CloudWatch Logs, SQS Queue & SNS Topic
resource "aws_cloudwatch_log_group" "worstcase_unencrypted_logs" {
  name              = "/aws/prod/unencrypted-logs"
  retention_in_days = 1
}

resource "aws_sqs_queue" "worstcase_unencrypted_queue" {
  name = "prod-unencrypted-payment-queue"
}

resource "aws_sns_topic" "worstcase_unencrypted_topic" {
  name = "prod-unencrypted-alerts"
}
