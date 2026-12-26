# Insecure Storage Configurations (Missing or Disabled Encryption at Rest)
# Strictly for static security scanning - NEVER apply to live cloud infrastructure.

# 1. S3 bucket without server-side encryption configured
resource "aws_s3_bucket" "unencrypted_backups" {
  bucket = "company-unencrypted-database-backups"

  tags = {
    Environment = "production"
    DataClass   = "restricted"
  }
}

# 2. EBS Volume with unencrypted storage
resource "aws_ebs_volume" "unencrypted_app_disk" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false

  tags = {
    Name        = "insecure-app-data-volume"
    Environment = "production"
  }
}

# 3. RDS DB Instance with unencrypted storage and public internet exposure
resource "aws_db_instance" "insecure_mysql_db" {
  allocated_storage       = 20
  engine                  = "mysql"
  engine_version          = "8.0"
  instance_class          = "db.t3.micro"
  db_name                 = "customerdb"
  username                = "dbadmin"
  password                = "HardcodedPlaintextSecret123!"
  skip_final_snapshot     = true
  storage_encrypted       = false
  publicly_accessible     = true
  backup_retention_period = 0

  tags = {
    Name        = "insecure-customer-database"
    Environment = "production"
    DataClass   = "confidential"
  }
}
