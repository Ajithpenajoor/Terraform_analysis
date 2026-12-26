# Hardened Compute & VPC Network Terraform Sample
# Demonstrates VPC Flow Logs, locked-down default Security Group, private subnets,
# default EBS encryption, and IMDSv2-enforced EC2 instances.
# Strictly for static security scanning - NEVER execute terraform apply.

data "aws_caller_identity" "current" {}

resource "aws_kms_key" "vpc_logs_cmk" {
  description             = "CMK for VPC Flow Logs encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableScopedKeyAdmin"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/NetworkSecurityAdmin"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowCloudWatchLogsEncryption"
        Effect = "Allow"
        Principal = {
          Service = "logs.us-east-1.amazonaws.com"
        }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*"
        ]
        Resource = "*"
      }
    ]
  })
}

# 1. VPC with Flow Logs and Locked-Down Default Security Group
resource "aws_vpc" "hardened_app_vpc" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = "hardened-prod-vpc"
    Environment = "production"
  }
}

resource "aws_default_security_group" "hardened_default_sg" {
  vpc_id = aws_vpc.hardened_app_vpc.id
  # Explicitly empty ingress and egress blocks lock down all traffic on the default SG
}

resource "aws_cloudwatch_log_group" "vpc_flow_log_group" {
  name              = "/aws/vpc/hardened-flow-logs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.vpc_logs_cmk.arn
}

resource "aws_iam_role" "vpc_flow_log_role" {
  name = "hardened-vpc-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "vpc-flow-logs.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "vpc_flow_log_policy" {
  name = "hardened-vpc-flow-logs-policy"
  role = aws_iam_role.vpc_flow_log_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogStreams"
        ]
        Resource = "${aws_cloudwatch_log_group.vpc_flow_log_group.arn}:*"
      }
    ]
  })
}

resource "aws_flow_log" "hardened_vpc_flow_log" {
  iam_role_arn    = aws_iam_role.vpc_flow_log_role.arn
  log_destination = aws_cloudwatch_log_group.vpc_flow_log_group.arn
  traffic_type    = "ALL"
  vpc_id          = aws_vpc.hardened_app_vpc.id
}

# 2. Private Subnet (No Auto-Assign Public IP)
resource "aws_subnet" "hardened_private_subnet" {
  vpc_id                  = aws_vpc.hardened_app_vpc.id
  cidr_block              = "10.20.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = false

  tags = {
    Name        = "hardened-private-app-subnet"
    Environment = "production"
  }
}

# 3. Account-level Default EBS Encryption & Hardened Security Group
resource "aws_ebs_encryption_by_default" "enforce_ebs_encryption" {
  enabled = true
}

resource "aws_security_group" "hardened_app_sg" {
  name        = "hardened-app-tier-sg"
  description = "Allows strictly scoped internal VPC HTTPS traffic"
  vpc_id      = aws_vpc.hardened_app_vpc.id

  ingress {
    description = "Internal ALB HTTPS ingress only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }

  egress {
    description = "Scoped internal egress"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }

  tags = {
    Environment = "production"
  }
}

# 4. Scoped IAM Role & Instance Profile for Hardened EC2 Instance
resource "aws_iam_role" "hardened_ec2_role" {
  name = "hardened-prod-ec2-role"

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
}

resource "aws_iam_instance_profile" "hardened_ec2_profile" {
  name = "hardened-prod-ec2-profile"
  role = aws_iam_role.hardened_ec2_role.name
}

# 5. Hardened EC2 Instance (Private IP, IAM Profile, IMDSv2 Enforced, Encrypted Root EBS, Monitoring)
resource "aws_instance" "hardened_app_server" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.medium"
  subnet_id                   = aws_subnet.hardened_private_subnet.id
  vpc_security_group_ids      = [aws_security_group.hardened_app_sg.id]
  iam_instance_profile        = aws_iam_instance_profile.hardened_ec2_profile.name
  associate_public_ip_address = false
  ebs_optimized               = true
  monitoring                  = true

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required" # Enforces IMDSv2 to prevent SSRF credential theft
  }

  root_block_device {
    encrypted   = true
    kms_key_id  = aws_kms_key.vpc_logs_cmk.arn
    volume_type = "gp3"
    volume_size = 30
  }

  tags = {
    Name        = "hardened-prod-app-server"
    Environment = "production"
    DataClass   = "confidential"
  }
}
