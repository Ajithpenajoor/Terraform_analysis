# Insecure Security Group Configurations (Overly Permissive Ingress Rules)
# Strictly for static security scanning - NEVER apply to live cloud infrastructure.

# 1. Security Group allowing unrestricted inbound traffic on all ports
resource "aws_security_group" "allow_all_inbound" {
  name        = "allow_all_inbound_sg"
  description = "Intentionally insecure: allows 0.0.0.0/0 on all ports"
  vpc_id      = "vpc-0123456789abcdef0"

  ingress {
    description = "Unrestricted ingress to all ports from any IPv4 address"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Unrestricted egress to all ports"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "insecure-wildcard-sg"
    Environment = "production"
  }
}

# 2. Security Group allowing SSH (port 22) and RDP (port 3389) from the entire internet
resource "aws_security_group" "open_admin_access" {
  name        = "open_admin_access_sg"
  description = "Intentionally insecure: exposes administrative management ports to 0.0.0.0/0"
  vpc_id      = "vpc-0123456789abcdef0"

  ingress {
    description = "SSH open to public internet"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP open to public internet"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "insecure-admin-ports-sg"
    Environment = "production"
  }
}
