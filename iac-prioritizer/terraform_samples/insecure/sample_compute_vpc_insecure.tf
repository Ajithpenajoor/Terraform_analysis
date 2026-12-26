# Exposed Compute & Unmonitored VPC Network Terraform Sample
# Demonstrates VPC lacking flow logs, public-IP subnets, permissive EC2 SG,
# and identically misconfigured Production vs Sandbox EC2 instances for AI contrast.
# Strictly for static security scanning - NEVER execute terraform apply.

# 1. VPC Without Flow Logs
resource "aws_vpc" "exposed_app_vpc" {
  cidr_block           = "172.16.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = "exposed-unmonitored-vpc"
    Environment = "production"
  }
}

# 2. Public Subnet Auto-Assigning Public IPs to All Instances
resource "aws_subnet" "exposed_public_subnet" {
  vpc_id                  = aws_vpc.exposed_app_vpc.id
  cidr_block              = "172.16.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = true

  tags = {
    Name        = "exposed-public-subnet"
    Environment = "production"
  }
}

# 3. Permissive EC2 Security Group Allowing SSH/RDP/HTTP/All Egress
resource "aws_security_group" "exposed_ec2_prod_sg" {
  name        = "exposed-ec2-prod-sg"
  description = "Allows SSH, HTTP, and unrestricted outbound traffic to 0.0.0.0/0"
  vpc_id      = aws_vpc.exposed_app_vpc.id

  ingress {
    description = "SSH open to entire internet"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTP open to entire internet"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Unrestricted outbound egress"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Environment = "production"
  }
}

# 4. Exposed Production EC2 Server (Public IP, IMDSv1, Unencrypted EBS, No Monitoring, No IAM Role)
resource "aws_instance" "exposed_prod_web" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.large"
  subnet_id                   = aws_subnet.exposed_public_subnet.id
  vpc_security_group_ids      = [aws_security_group.exposed_ec2_prod_sg.id]
  associate_public_ip_address = true
  ebs_optimized               = false
  monitoring                  = false

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  root_block_device {
    encrypted   = false
    volume_type = "gp2"
    volume_size = 50
  }

  tags = {
    Name        = "prod-customer-portal-web"
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 5. Identically Configured Sandbox EC2 Worker (Demonstrates Contextual Demotion)
resource "aws_instance" "exposed_sandbox_worker" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.exposed_public_subnet.id
  vpc_security_group_ids      = [aws_security_group.exposed_ec2_prod_sg.id]
  associate_public_ip_address = true
  ebs_optimized               = false
  monitoring                  = false

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  root_block_device {
    encrypted   = false
    volume_type = "gp2"
    volume_size = 20
  }

  tags = {
    Name        = "sandbox-ephemeral-load-tester"
    Environment = "sandbox"
    DataClass   = "public"
  }
}
