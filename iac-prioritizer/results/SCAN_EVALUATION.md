# Checkov Static Scan Evaluation Report

**Scan Date**: 2026-10-19  
**Checkov Engine**: v3.3.29 (Framework: Terraform HCL2)  
**Execution Mode**: Local offline AST analysis (`--soft-fail --output json`)  
**Safety Status**: Zero live cloud calls, zero credentials used, zero infrastructure applied.

---

## 1. High-Level Scan Metrics

| Testbed Suite | Resources Scanned | Checks Evaluated | Passed Checks | Failed Checks | Primary Finding Categories |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`terraform_samples/insecure`** | 14 | 96 | 35 | **61** | Public Access, Unencrypted Storage, Overly Permissive SGs, Administrative Wildcard IAM |
| **`terraform_samples/secure`** | 17 | 75 | **63** | **12** | Secondary enterprise hygiene rules (logging, replication, lifecycle) |

---

## 2. Expected vs. Observed Findings Comparison

### A. AWS S3 Public Access Configurations
*Files: `terraform_samples/insecure/s3_public_access.tf` vs `terraform_samples/secure/s3_public_access.tf`*

| Check ID | Description | Expected Status | Observed Insecure | Observed Secure | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CKV_AWS_53` | Ensure S3 bucket has block public ACLs enabled | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `block_public_acls = false` |
| `CKV_AWS_54` | Ensure S3 bucket has block public policy enabled | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `block_public_policy = false` |
| `CKV_AWS_55` | Ensure S3 bucket has ignore public ACLs enabled | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `ignore_public_acls = false` |
| `CKV_AWS_56` | Ensure S3 bucket has 'restrict_public_buckets' enabled | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `restrict_public_buckets = false` |
| `CKV_AWS_20` | S3 bucket has an ACL allowing public READ access | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `acl = "public-read"` |
| `CKV_AWS_70` | S3 bucket policy does not allow action with any Principal | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `Principal = "*"` on S3 policy |

---

### B. Storage Encryption
*Files: `terraform_samples/insecure/storage_encryption.tf` vs `terraform_samples/secure/storage_encryption.tf`*

| Check ID | Description | Expected Status | Observed Insecure | Observed Secure | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CKV_AWS_3` | Ensure all data stored in EBS is securely encrypted | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `encrypted = false` on EBS volume |
| `CKV_AWS_189`| EBS volume encrypted by KMS CMK | Failed in Insecure | **FAILED** | **PASSED** | Secure sample uses customer managed KMS key |
| `CKV_AWS_16` | Ensure all data stored in RDS is encrypted at rest | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `storage_encrypted = false` on RDS |
| `CKV_AWS_17` | Ensure all data stored in RDS is not publicly accessible | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `publicly_accessible = true` on RDS |
| `CKV_AWS_145`| Ensure S3 buckets are encrypted with KMS by default | Failed in Insecure | **FAILED** | **PASSED** | Triggered by missing KMS SSE configuration |
| `CKV_AWS_293`| Ensure AWS database instances have deletion protection | Failed in Insecure | **FAILED** | **PASSED** | Secure sample enables `deletion_protection = true` |

---

### C. Overly Permissive Security Groups
*Files: `terraform_samples/insecure/security_groups.tf` vs `terraform_samples/secure/security_groups.tf`*

| Check ID | Description | Expected Status | Observed Insecure | Observed Secure | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CKV_AWS_24` | Ensure no security groups allow ingress from 0.0.0.0/0 to port 22 | Failed in Insecure | **FAILED** | **PASSED** | Insecure sample opened port 22 to 0.0.0.0/0 |
| `CKV_AWS_25` | Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389 | Failed in Insecure | **FAILED** | **PASSED** | Insecure sample opened port 3389 to 0.0.0.0/0 |
| `CKV_AWS_260`| Ensure no security groups allow ingress from 0.0.0.0/0 to port 80 | Failed in Insecure | **FAILED** | **PASSED** | Triggered by wildcard protocol="-1" on `allow_all_inbound` |
| `CKV_AWS_277`| Ensure no security groups allow ingress from 0.0.0.0/0 to port -1 | Failed in Insecure | **FAILED** | **PASSED** | All-ports inbound rule flag |
| `CKV_AWS_382`| Ensure no security groups allow egress from 0.0.0.0/0 to port -1 | Failed in Insecure | **FAILED** | **PASSED** | Unrestricted egress rule flag |

---

### D. Excessive IAM Permissions
*Files: `terraform_samples/insecure/iam_policies.tf` vs `terraform_samples/secure/iam_policies.tf`*

| Check ID | Description | Expected Status | Observed Insecure | Observed Secure | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CKV_AWS_62` | Ensure IAM policies that allow full "*-*" administrative privileges are not created | Failed in Insecure | **FAILED** | **PASSED** | Triggered by `"Action": "*", "Resource": "*"` |
| `CKV_AWS_63` | Ensure no IAM policies allow "*" as a statement's actions | Failed in Insecure | **FAILED** | **PASSED** | Triggered by administrative wildcard statement |
| `CKV_AWS_286`| Ensure IAM policies do not allow privilege escalation | Failed in Insecure | **FAILED** | **PASSED** | Identified potential privilege escalation vector |
| `CKV_AWS_287`| Ensure IAM policies do not allow credentials exposure | Failed in Insecure | **FAILED** | **PASSED** | Full admin policy flags credential theft risks |
| `CKV_AWS_288`| Ensure IAM policies do not allow data exfiltration | Failed in Insecure | **FAILED** | **PASSED** | Triggered on both `admin_wildcard` and `s3_full_wildcard` |
| `CKV_AWS_289`| Ensure IAM policies do not allow permissions management without constraints | Failed in Insecure | **FAILED** | **PASSED** | Unscoped permissions modification |
| `CKV_AWS_290`| Ensure IAM policies do not allow write access without constraints | Failed in Insecure | **FAILED** | **PASSED** | Unscoped write actions |
| `CKV_AWS_355`| Ensure no IAM policies allow "*" as statement's resource for restrictable actions | Failed in Insecure | **FAILED** | **PASSED** | Triggered on wildcard resource definitions |

---

## 3. Analysis of Remaining Non-Passing Checks in Secure Samples

In the secure testbed, 12 checks were flagged. These fall into **peripheral operational hygiene** rules that are orthogonal to the specific 4 target scenarios:
1. `CKV2_AWS_5` (Security group attached to another resource): Expected in isolated static files because no EC2 instance is defined to attach to the SG.
2. `CKV_AWS_18` (S3 access logging): Requires an auxiliary log-aggregation S3 bucket target.
3. `CKV2_AWS_61` / `CKV2_AWS_62` (S3 lifecycle rules & event notifications): Optional lifecycle transitions and SNS/SQS event integration.
4. `CKV_AWS_118` (RDS enhanced monitoring): Requires provisioning an `aws_iam_role` with `AmazonRDSEnhancedMonitoringRole`.
5. `CKV_AWS_144` (S3 cross-region replication): Multi-region replication requiring secondary destination bucket.
6. `CKV_AWS_33` (KMS key policy wildcard principal): Checkov recommends scoping root KMS policy strictly to account roles.

These 12 findings are legitimate static analysis observations that serve as great training features for distinguishing core security misconfigurations from operational hygiene.
