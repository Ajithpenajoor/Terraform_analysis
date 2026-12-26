"""
Unit and integration tests for backend/app/scanner.py.

Tests path validation, JSON parsing, mocked error handling (timeouts, malformed JSON,
non-zero exit codes), zero-finding success, and live local Terraform scans.
"""

import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

from app.scanner import (
    CheckovExecutionError,
    CheckovScanner,
    CheckovTimeoutError,
    InvalidPathError,
    MalformedOutputError,
    NormalizedFinding,
    ScanResult,
    ScanSummary,
    parse_checkov_output,
    scan_terraform,
    validate_target_path,
)

# Project root calculation
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
SAMPLES_DIR = PROJECT_ROOT / "terraform_samples"


# ===========================================================================
# 1. Path Validation Tests
# ===========================================================================

def test_validate_target_path_valid_directory():
    insecure_dir = SAMPLES_DIR / "insecure"
    validated = validate_target_path(insecure_dir)
    assert validated.is_dir()
    assert validated == insecure_dir.resolve()


def test_validate_target_path_valid_tf_file():
    tf_file = SAMPLES_DIR / "insecure" / "s3_public_access.tf"
    validated = validate_target_path(tf_file)
    assert validated.is_file()
    assert validated.suffix == ".tf"


def test_validate_target_path_nonexistent():
    bad_path = SAMPLES_DIR / "nonexistent_directory_12345"
    with pytest.raises(InvalidPathError, match="does not exist"):
        validate_target_path(bad_path)


def test_validate_target_path_invalid_extension(tmp_path):
    txt_file = tmp_path / "not_terraform.txt"
    txt_file.write_text("hello world")
    with pytest.raises(InvalidPathError, match="not a valid Terraform"):
        validate_target_path(txt_file)


def test_validate_target_path_empty():
    with pytest.raises(InvalidPathError, match="must not be empty"):
        validate_target_path("")


def test_validate_target_path_boundary_enforcement(tmp_path):
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    outside_file = tmp_path / "outside.tf"
    outside_file.write_text('resource "aws_s3_bucket" "test" {}')

    with pytest.raises(InvalidPathError, match="traverses outside"):
        validate_target_path(outside_file, allowed_base_dir=allowed_dir)


# ===========================================================================
# 2. JSON Output Parsing Tests (Mocked Data)
# ===========================================================================

def test_parse_checkov_output_standard():
    mock_payload = {
        "check_type": "terraform",
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_20",
                    "check_name": "S3 Bucket has an ACL defined granting public READ access",
                    "resource": "aws_s3_bucket.legacy_web_assets",
                    "file_path": "/s3_public_access.tf",
                    "file_abs_path": "/abs/s3_public_access.tf",
                    "file_line_range": [15, 30],
                    "severity": "HIGH",
                    "guideline": "https://docs.prismacloud.io/ckv_aws_20",
                    "bc_category": "Storage",
                    "code_block": [[15, "acl = \"public-read\""]],
                    "check_result": {"result": "FAILED"},
                }
            ],
            "passed_checks": [
                {
                    "check_id": "CKV_AWS_19",
                    "check_name": "Ensure S3 bucket has SSE enabled",
                    "resource": "aws_s3_bucket.secure_vault",
                    "file_path": "/s3_storage.tf",
                    "file_line_range": [1, 10],
                    "check_result": {"result": "PASSED"},
                }
            ],
        },
        "summary": {
            "passed": 1,
            "failed": 1,
            "skipped": 0,
            "parsing_errors": 0,
            "resource_count": 2,
            "checkov_version": "3.3.29",
        },
    }

    result = parse_checkov_output(mock_payload, target_path_str="mock/path")
    assert result.success is True
    assert result.summary.failed == 1
    assert result.summary.passed == 1
    assert len(result.findings) == 1
    assert len(result.passed_checks) == 1

    finding = result.findings[0]
    assert finding.check_id == "CKV_AWS_20"
    assert finding.title == "S3 Bucket has an ACL defined granting public READ access"
    assert finding.resource_id == "aws_s3_bucket.legacy_web_assets"
    assert finding.severity == "HIGH"
    assert finding.line_range == [15, 30]
    assert finding.guideline == "https://docs.prismacloud.io/ckv_aws_20"
    assert finding.status == "FAILED"
    assert finding.category == "Storage"


def test_parse_checkov_output_null_severity_unspecified():
    mock_payload = {
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_53",
                    "check_name": "Ensure S3 bucket has block public ACLs",
                    "resource": "aws_s3_bucket_public_access_block.test",
                    "file_path": "/s3.tf",
                    "severity": None,
                }
            ]
        },
        "summary": {"passed": 0, "failed": 1},
    }
    result = parse_checkov_output(mock_payload)
    assert result.success is True
    assert len(result.findings) == 1
    assert result.findings[0].severity == "UNSPECIFIED"


def test_parse_checkov_output_empty_string():
    result = parse_checkov_output("", target_path_str="empty/path")
    assert result.success is True
    assert result.summary.failed == 0
    assert result.summary.passed == 0
    assert len(result.findings) == 0


def test_parse_checkov_output_zero_findings():
    mock_payload = {
        "results": {"failed_checks": [], "passed_checks": []},
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "resource_count": 0},
    }
    result = parse_checkov_output(mock_payload)
    assert result.success is True
    assert len(result.findings) == 0
    assert result.summary.failed == 0


def test_parse_checkov_output_with_leading_stdout_logs():
    raw_text = """[INFO] Initializing checkov framework...
[INFO] Loaded 400 policies.
{
  "results": {
    "failed_checks": [
      {
        "check_id": "CKV_AWS_24",
        "check_name": "SSH open to world",
        "resource": "aws_security_group.sg",
        "file_path": "/sg.tf"
      }
    ]
  },
  "summary": {"failed": 1, "passed": 0}
}
"""
    result = parse_checkov_output(raw_text)
    assert result.success is True
    assert len(result.findings) == 1
    assert result.findings[0].check_id == "CKV_AWS_24"


def test_parse_checkov_output_malformed_json():
    with pytest.raises(MalformedOutputError, match="no parseable JSON document|Failed to decode"):
        parse_checkov_output("{ this is not valid json")


# ===========================================================================
# 3. Subprocess Execution & Error Handling Tests
# ===========================================================================

def test_scanner_handles_timeout():
    scanner = CheckovScanner(timeout_seconds=1)
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="checkov", timeout=1)):
        result = scanner.scan(SAMPLES_DIR / "insecure")
        assert result.success is False
        assert "timed out after 1 seconds" in result.error_message
        assert len(result.findings) == 0


def test_scanner_handles_missing_executable():
    scanner = CheckovScanner(python_executable="non_existent_python_binary_xyz")
    result = scanner.scan(SAMPLES_DIR / "insecure")
    assert result.success is False
    assert ("not found" in result.error_message.lower() or "failed" in result.error_message.lower())
    assert len(result.findings) == 0


def test_scanner_handles_nonzero_exit_code_without_output():
    scanner = CheckovScanner()
    mock_proc = MagicMock(returncode=2, stdout="", stderr="Fatal syntax parsing error in HCL")
    with patch("subprocess.run", return_value=mock_proc):
        result = scanner.scan(SAMPLES_DIR / "insecure")
        assert result.success is False
        assert "Checkov failed with exit code 2" in result.error_message
        assert "Fatal syntax parsing error in HCL" in result.error_message
        assert len(result.findings) == 0


def test_scanner_does_not_fabricate_findings_on_error():
    scanner = CheckovScanner()
    with patch("subprocess.run", side_effect=Exception("Unexpected crash")):
        result = scanner.scan(SAMPLES_DIR / "insecure")
        assert result.success is False
        assert len(result.findings) == 0
        assert "Unexpected crash" in result.error_message


# ===========================================================================
# 4. Live Local Sample Scan Integration Tests
# ===========================================================================

def test_live_scan_insecure_s3_file():
    target = SAMPLES_DIR / "insecure" / "s3_public_access.tf"
    result = scan_terraform(target)

    assert result.success is True
    assert result.summary.failed > 0
    assert len(result.findings) > 0

    check_ids = [f.check_id for f in result.findings]
    # Check that known public access checks are captured
    assert any(cid in check_ids for cid in ["CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_20", "CKV_AWS_70"])

    # Verify field preservation
    sample_finding = result.findings[0]
    assert sample_finding.check_id
    assert sample_finding.title
    assert sample_finding.resource_id
    assert sample_finding.file_path
    assert sample_finding.severity in ["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNSPECIFIED"]


def test_live_scan_secure_s3_file():
    target = SAMPLES_DIR / "secure" / "s3_public_access.tf"
    result = scan_terraform(target)

    assert result.success is True
    assert result.summary.passed > 0
    # Core public access checks should NOT be among the failed findings for the secure file
    failed_cids = [f.check_id for f in result.findings]
    assert "CKV_AWS_53" not in failed_cids
    assert "CKV_AWS_54" not in failed_cids
    assert "CKV_AWS_20" not in failed_cids
