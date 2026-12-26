# Terraform Security Samples Directory

This directory contains static AWS Terraform HCL configurations curated for evaluating Checkov SAST detection and demonstrating AI-based contextual risk prioritization.

> **Safety Notice:** All files here are strictly static Infrastructure as Code samples without real credentials or live AWS account identifiers. **Never run `terraform apply` or deploy these configurations to any cloud provider.**

---

## 1. Quick-Reference Sample Files

### Secure Showcase Samples (`terraform_samples/secure/`)
| File Name | Scenario Focus | Observed Checkov Result (v3.3.29) |
| :--- | :--- | :--- |
| **`sample_most_secure.tf`** | **Most Secure Gold-Standard Baseline**: KMS CMK with rotation & non-wildcard policy, encrypted EBS, DynamoDB with PITR, encrypted CloudWatch Logs (365d), encrypted SQS/SNS, auto-rotated Secrets Manager, scoped IAM | **28 Passed, 0 Failed** (100% Pass) |
| **`sample_compute_vpc_secure.tf`** | **Hardened Compute & VPC**: VPC Flow Logs, empty locked-down default SG, private subnet (`map_public_ip_on_launch = false`), default EBS encryption, IAM-attached IMDSv2 EC2 | **44 Passed, 0 Failed** (100% Pass) |
| **`sample_audit_messaging_secure.tf`** | **Hardened Audit & Messaging**: KMS CMK, KMS-encrypted CloudWatch Logs, SNS, SQS, Secrets Manager with rotation, DynamoDB with PITR | **16 Passed, 0 Failed** (100% Pass) |
| `s3_public_access.tf` | Hardened S3 Public Access Block, Ownership Controls & TLS-only policy | Passes all S3 public access rules |
| `storage_encryption.tf` | KMS-encrypted S3, EBS, and private deletion-protected RDS | Passes all core encryption rules |
| `security_groups.tf` | Scoped partner HTTPS & internal bastion SSH rules | Passes all public ingress rules |
| `iam_policies.tf` | Least-privilege scoped S3 read-only policy & EC2 role | Passes all wildcard IAM rules |

### Insecure Showcase Samples (`terraform_samples/insecure/`)
| File Name | Scenario Focus | Observed Checkov Result (v3.3.29) |
| :--- | :--- | :--- |
| **`sample_least_secure.tf`** | **Least Secure Worst-Case Exposure**: Multi-domain misconfigurations across S3, RDS, EBS, EC2, Security Groups, IAM `*:*`, KMS, DynamoDB, CloudWatch Logs, SQS, and SNS (mix of Production & Sandbox assets) | **29 Passed, 66 Failed** |
| **`sample_compute_vpc_insecure.tf`** | **Exposed Compute & VPC**: VPC without Flow Logs, auto-public subnet, open SG, plus identical `exposed_prod_web` (Production) vs `exposed_sandbox_worker` (Sandbox) EC2 instances | **6 Passed, 18 Failed** |
| **`sample_audit_messaging_insecure.tf`** | **Exposed Audit & Messaging**: Wildcard unrotated KMS, unencrypted CloudTrail without validation, open SNS/SQS wildcard policies, unrotated Secrets Manager, dev DynamoDB | **9 Passed, 18 Failed** |
| `s3_public_access.tf` | Production `public_data_lake` vs Development `legacy_web_assets` public S3 buckets | Detects `CKV_AWS_53`-`56`, `CKV_AWS_20`, `CKV_AWS_70` |
| `storage_encryption.tf` | Unencrypted S3 backups, unencrypted EBS, and public unencrypted RDS | Detects `CKV_AWS_3`, `CKV_AWS_16`, `CKV_AWS_17`, `CKV_AWS_145` |
| `security_groups.tf` | Open `0.0.0.0/0` all-ports SG and SSH/RDP admin port exposure | Detects `CKV_AWS_24`, `CKV_AWS_25`, `CKV_AWS_260`, `CKV_AWS_277`, `CKV_AWS_382` |
| `iam_policies.tf` | Full administrative `*:*` wildcard and `s3:*` wildcard IAM policies | Detects `CKV_AWS_62`, `CKV_AWS_63`, `CKV_AWS_286`-`290`, `CKV_AWS_355` |

---

## 2. Recommended Live Demo Flow for Project Review
1. **Zero-Finding Baseline**: Scan `terraform_samples/secure/sample_most_secure.tf` (28 Passed, **0 Failed**) or `terraform_samples/secure/sample_compute_vpc_secure.tf` (44 Passed, **0 Failed**) to show Checkov passing hardened enterprise IaC.
2. **Worst-Case Prioritization**: Scan `terraform_samples/insecure/sample_least_secure.tf` (**66 Failed**) to show how XGBoost promotes production/restricted findings (`worstcase_prod_lake`, `worstcase_payment_db`) to the top as **CRITICAL** while demoting `worstcase_sandbox_scratch` and `worstcase_dev_test_sg`.
3. **Same Code, Different Context**: Scan `terraform_samples/insecure/sample_compute_vpc_insecure.tf` (**18 Failed**) and compare `aws_instance.exposed_prod_web` (Production / Restricted) against the identically configured `aws_instance.exposed_sandbox_worker` (Sandbox / Public) to demonstrate contextual AI score divergence.
