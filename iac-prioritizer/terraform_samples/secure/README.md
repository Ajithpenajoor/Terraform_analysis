# Secure Terraform Testbed Samples

This directory holds hardened, security-compliant Terraform Infrastructure as Code (IaC) configurations designed to serve as the positive baseline for Checkov scans.

---

## 1. Summary of Secure Samples

| File | Scenario | Security Hardening Applied |
| :--- | :--- | :--- |
| `sample_most_secure.tf` | **Most Secure Gold-Standard** | CMK with rotation & non-wildcard IAM root trust, encrypted EBS, DynamoDB w/ KMS & PITR, CloudWatch Logs w/ KMS & 365d retention, KMS-encrypted SQS/SNS, Secrets Manager w/ rotation, scoped IAM (**Checkov: 28 Passed, 0 Failed**) |
| `sample_compute_vpc_secure.tf` | **Hardened Compute & VPC** | VPC Flow Logs to KMS CloudWatch Logs, locked-down default SG, private subnet (`map_public_ip_on_launch = false`), default EBS encryption, IMDSv2 EC2 w/ IAM instance profile & encrypted root disk (**Checkov: 44 Passed, 0 Failed**) |
| `sample_audit_messaging_secure.tf` | **Hardened Audit & Messaging** | Non-wildcard CMK w/ rotation, encrypted CloudWatch Logs, SNS, SQS, Secrets Manager w/ rotation, DynamoDB w/ PITR (**Checkov: 16 Passed, 0 Failed**) |
| `s3_public_access.tf` | S3 Public Access | All 4 Public Access Block settings enabled (`true`), Bucket Owner Enforced ownership controls, bucket policy enforcing TLS requests only (`aws:SecureTransport`) |
| `storage_encryption.tf` | Storage Encryption | Customer Managed KMS key with key rotation, S3 bucket with KMS SSE and versioning, EBS volume with KMS encryption, RDS instance with KMS storage encryption, private accessibility, and deletion protection |
| `security_groups.tf` | Network Ingress Rules | Scoped HTTPS ingress (restricted CIDR, not `0.0.0.0/0`), administrative SSH restricted to internal RFC1918 subnet (`10.0.10.0/24`), scoped egress |
| `iam_policies.tf` | Scoped IAM Privileges | Least-privilege IAM policy with explicit read-only actions scoped to specific resource ARNs, no wildcard (`"*"`) actions or resources |

---

## 2. Operational Safety
These files are **strictly static models** for offline AST and policy validation. They do not contain live AWS account IDs or credentials, and must **never** be planned or applied (`terraform apply`) against cloud environments.
