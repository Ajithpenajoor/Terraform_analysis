# Insecure Terraform Testbed Samples

This directory holds intentionally vulnerable Terraform Infrastructure as Code (IaC) configurations designed to evaluate Checkov's static analysis rules and provide raw vulnerability signals for the AI risk prioritizer.

---

## 1. Summary of Insecure Samples

| File | Scenario | Key Misconfigurations |
| :--- | :--- | :--- |
| `sample_least_secure.tf` | **Least Secure Worst-Case Exposure** | Unencrypted public S3 lake, open public RDS, unencrypted EBS, `0.0.0.0/0` SG all ports + SSH/RDP, `*:*` root IAM, IMDSv1 public EC2, unrotated wildcard KMS, unencrypted DynamoDB/Logs/SQS/SNS (**Checkov: 29 Passed, 66 Failed**) |
| `sample_compute_vpc_insecure.tf` | **Exposed Compute & VPC** | VPC without Flow Logs, auto-public subnet, `0.0.0.0/0` SSH SG, identically misconfigured Production EC2 (`exposed_prod_web`) vs Sandbox EC2 (`exposed_sandbox_worker`) (**Checkov: 6 Passed, 18 Failed**) |
| `sample_audit_messaging_insecure.tf` | **Exposed Audit, Secrets & Messaging** | Unrotated wildcard KMS, unencrypted single-region CloudTrail without validation, open SNS/SQS wildcard policies, unencrypted Secrets Manager, dev DynamoDB (**Checkov: 9 Passed, 18 Failed**) |
| `s3_public_access.tf` | S3 Public Access | Disabled Public Access Block, open `0.0.0.0/0` bucket policy, `public-read` ACL |
| `storage_encryption.tf` | Storage Encryption | Missing S3 SSE, unencrypted EBS volume (`encrypted = false`), unencrypted RDS instance (`storage_encrypted = false`), public RDS endpoint |
| `security_groups.tf` | Permissive Network Rules | Unrestricted ingress (`0.0.0.0/0`) across all ports, open administrative ports 22 (SSH) and 3389 (RDP) |
| `iam_policies.tf` | Excessive IAM Privileges | Wildcard administrative policy (`Action: "*", Resource: "*"`), full S3 wildcard (`Action: "s3:*"`), attached administrative role |

---

## 2. File Descriptions & Potential Checkov Rules

### `s3_public_access.tf`
- **Target Resources**: `aws_s3_bucket`, `aws_s3_bucket_public_access_block`, `aws_s3_bucket_policy`, `aws_s3_bucket_acl`.
- **Potential Policy Triggers**:
  - `CKV_AWS_53`: Ensure S3 bucket has block public ACLs enabled.
  - `CKV_AWS_54`: Ensure S3 bucket has block public policy enabled.
  - `CKV_AWS_55`: Ensure S3 bucket has ignore public ACLs enabled.
  - `CKV_AWS_56`: Ensure S3 bucket has restrict public buckets enabled.
  - `CKV_AWS_20`: Ensure S3 bucket has no public read ACL.
  - `CKV_AWS_18`: Ensure S3 bucket access logging is enabled.
  - `CKV_AWS_21`: Ensure S3 bucket versioning is enabled.

### `storage_encryption.tf`
- **Target Resources**: `aws_s3_bucket`, `aws_ebs_volume`, `aws_db_instance`.
- **Potential Policy Triggers**:
  - `CKV_AWS_19`: Ensure S3 bucket has server-side encryption enabled.
  - `CKV_AWS_3`: Ensure EBS volume encryption is enabled.
  - `CKV_AWS_16`: Ensure RDS storage encryption is enabled.
  - `CKV_AWS_17`: Ensure RDS instances are not publicly accessible.
  - `CKV_AWS_293`: Ensure AWS Database instance deletion protection is enabled.

### `security_groups.tf`
- **Target Resources**: `aws_security_group`.
- **Potential Policy Triggers**:
  - `CKV_AWS_260`: Ensure no security group allows ingress from 0.0.0.0/0 to all ports.
  - `CKV_AWS_24`: Ensure no security group allows ingress from 0.0.0.0/0 to port 22.
  - `CKV_AWS_25`: Ensure no security group allows ingress from 0.0.0.0/0 to port 3389.

### `iam_policies.tf`
- **Target Resources**: `aws_iam_policy`, `aws_iam_role`, `aws_iam_role_policy_attachment`.
- **Potential Policy Triggers**:
  - `CKV_AWS_62`: Ensure IAM policies do not allow full administrative privileges.
  - `CKV_AWS_1`: Ensure IAM policies do not allow unrestricted actions on all resources.

---

## 3. Operational Safety
These files are **strictly static models** for offline AST and policy validation. They do not contain live AWS account IDs or credentials, and must **never** be planned or applied (`terraform apply`) against cloud environments.
