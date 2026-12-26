# Secure Security Group Configurations (Least-Privilege Ingress & Scoped Networks)
# Strictly for static security scanning - NEVER apply to live cloud infrastructure.

resource "aws_security_group" "hardened_web_tier" {
  name        = "hardened_web_tier_sg"
  description = "Allows strictly controlled inbound HTTPS and scoped bastion SSH"
  vpc_id      = "vpc-0123456789abcdef0"

  # Scoped HTTPS ingress (no unrestricted 0.0.0.0/0)
  ingress {
    description = "Allow inbound HTTPS from trusted partner CIDR range"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["198.51.100.0/24"]
  }

  # Scoped SSH ingress from internal bastion host subnet only (RFC1918)
  ingress {
    description = "Allow SSH strictly from internal administrative bastion subnet"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.10.0/24"]
  }

  # Scoped egress to internal VPC ranges only
  egress {
    description = "Allow outbound HTTPS for internal API calls"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  tags = {
    Name        = "hardened-web-sg"
    Environment = "production"
  }
}
