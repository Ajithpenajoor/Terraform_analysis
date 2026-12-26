"""
Checkov Security Scanner Module.

Provides safe subprocess-based execution of Checkov static analysis for Terraform
infrastructure code, JSON parsing into normalized schemas, robust error handling,
and path boundary enforcement.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Custom Exceptions
# ---------------------------------------------------------------------------

class ScannerError(Exception):
    """Base exception for all scanner module errors."""
    pass


class InvalidPathError(ScannerError):
    """Raised when the specified target path is invalid, missing, or disallowed."""
    pass


class CheckovExecutionError(ScannerError):
    """Raised when Checkov CLI execution fails or returns an error exit code."""
    pass


class CheckovTimeoutError(ScannerError):
    """Raised when Checkov execution exceeds the configured timeout."""
    pass


class MalformedOutputError(ScannerError):
    """Raised when Checkov output cannot be decoded into valid JSON."""
    pass


# ---------------------------------------------------------------------------
# Normalized Schemas
# ---------------------------------------------------------------------------

class NormalizedFinding(BaseModel):
    """Normalized schema for an individual policy finding from Checkov."""
    model_config = ConfigDict(extra="ignore")

    check_id: str = Field(description="Unique policy identifier, e.g., CKV_AWS_20")
    title: str = Field(description="Descriptive check title or policy rule name")
    resource_id: str = Field(description="Terraform resource identifier, e.g., aws_s3_bucket.my_bucket")
    file_path: str = Field(description="Relative or normalized file path where violation occurred")
    file_abs_path: Optional[str] = Field(default=None, description="Absolute file path on local filesystem")
    line_range: list[int] = Field(default_factory=list, description="[start_line, end_line] in source file")
    severity: str = Field(default="UNSPECIFIED", description="Base severity level (LOW, MEDIUM, HIGH, CRITICAL, UNSPECIFIED)")
    guideline: Optional[str] = Field(default=None, description="Remediation guideline URL or instructions")
    status: str = Field(default="FAILED", description="Check status: FAILED, PASSED, or SKIPPED")
    category: Optional[str] = Field(default=None, description="Finding category, e.g., IAM, Storage, Networking")
    code_block: Optional[list[Any]] = Field(default=None, description="Offending code lines from the source file")


class ScanSummary(BaseModel):
    """Aggregated summary of scan statistics."""
    model_config = ConfigDict(extra="ignore")

    passed: int = Field(default=0, description="Total passed checks count")
    failed: int = Field(default=0, description="Total failed checks count")
    skipped: int = Field(default=0, description="Total skipped checks count")
    parsing_errors: int = Field(default=0, description="Count of files with parsing errors")
    resource_count: int = Field(default=0, description="Total Terraform resources analyzed")
    checkov_version: Optional[str] = Field(default=None, description="Detected Checkov engine version")


class ScanResult(BaseModel):
    """Standardized result returned from a scan operation."""
    model_config = ConfigDict(extra="ignore")

    success: bool = Field(description="True if scan executed and parsed without unrecoverable errors")
    target_path: str = Field(description="Path scanned")
    summary: ScanSummary = Field(default_factory=ScanSummary, description="Scan summary metrics")
    findings: list[NormalizedFinding] = Field(default_factory=list, description="Normalized failed checks")
    passed_checks: list[NormalizedFinding] = Field(default_factory=list, description="Normalized passed checks")
    error_message: Optional[str] = Field(default=None, description="Descriptive error message on failure")
    scan_duration_seconds: float = Field(default=0.0, description="Execution duration in seconds")


# ---------------------------------------------------------------------------
# Path Validation
# ---------------------------------------------------------------------------

MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB


def validate_target_path(
    target_path: Union[str, Path],
    allowed_base_dir: Optional[Union[str, Path]] = None,
    max_file_size_bytes: int = MAX_FILE_SIZE_BYTES,
) -> Path:
    """
    Validates a local Terraform file or directory path.

    Enforces:
    - Path must exist on the local filesystem.
    - Path must be a .tf file or a directory.
    - File size must not exceed max_file_size_bytes.
    - If allowed_base_dir is supplied, path must reside within the allowed base boundary.
    - Rejects path traversal and dangerous root system locations.
    """
    if not target_path or not str(target_path).strip():
        raise InvalidPathError("Target path must not be empty.")

    try:
        raw_p = Path(target_path)
        if not raw_p.is_absolute() and allowed_base_dir is not None:
            candidate = (Path(allowed_base_dir) / raw_p).resolve()
            if candidate.exists():
                resolved = candidate
            else:
                resolved = raw_p.resolve()
        else:
            resolved = raw_p.resolve()
    except Exception as e:
        raise InvalidPathError(f"Cannot resolve path '{target_path}': {e}") from e

    if not resolved.exists():
        raise InvalidPathError(f"Target path does not exist: '{resolved}'")

    # Reject dangerous system roots
    system_roots = [Path(resolved.anchor)]
    if sys.platform == "win32":
        windir = os.environ.get("WINDIR", "C:\\Windows")
        system_roots.append(Path(windir).resolve())
    if resolved in system_roots:
        raise InvalidPathError(f"Targeting root or system directory '{resolved}' is forbidden.")

    # Boundary confinement
    if allowed_base_dir is not None:
        base_resolved = Path(allowed_base_dir).resolve()
        try:
            resolved.relative_to(base_resolved)
        except ValueError:
            raise InvalidPathError(
                f"Path '{resolved}' traverses outside allowed directory boundary '{base_resolved}'."
            )

    # Must be either a directory or a .tf file
    if resolved.is_file():
        if resolved.suffix.lower() != ".tf":
            raise InvalidPathError(f"File '{resolved.name}' is not a valid Terraform (.tf) file.")
        if resolved.stat().st_size > max_file_size_bytes:
            raise InvalidPathError(
                f"File size ({resolved.stat().st_size} bytes) exceeds maximum allowed limit ({max_file_size_bytes} bytes)."
            )
    elif not resolved.is_dir():
        raise InvalidPathError(f"Path '{resolved}' is neither a regular file nor a directory.")

    return resolved


def is_checkov_available(python_executable: Optional[str] = None) -> bool:
    """Checks whether Checkov is installed and importable."""
    try:
        import importlib.util
        return importlib.util.find_spec("checkov") is not None
    except Exception:
        return False



# ---------------------------------------------------------------------------
# Output Parsing Logic
# ---------------------------------------------------------------------------

def parse_checkov_output(raw_output: Union[str, dict, list], target_path_str: str = "") -> ScanResult:
    """
    Parses raw Checkov JSON output into a normalized ScanResult.
    
    Handles:
    - Single dictionary output (standard single framework).
    - List of dictionaries (multiple frameworks).
    - Empty or zero-finding scans.
    - Missing or null severity fields.
    """
    if isinstance(raw_output, str):
        cleaned = raw_output.strip()
        if not cleaned:
            # Empty output with no findings
            return ScanResult(
                success=True,
                target_path=target_path_str,
                summary=ScanSummary(),
                findings=[],
                passed_checks=[],
            )
        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError:
            # Fallback: Extract JSON body if logging messages precede or follow JSON
            match = re.search(r"(\{[\s\S]*\}|\[\s*\{[\s\S]*\}\s*\])", cleaned)
            if match:
                try:
                    data = json.loads(match.group(1))
                except json.JSONDecodeError as exc:
                    raise MalformedOutputError(f"Failed to decode extracted Checkov JSON: {exc}") from exc
            else:
                raise MalformedOutputError(f"Checkov output contained no parseable JSON document: {cleaned[:300]}")
    else:
        data = raw_output

    failed_findings: list[NormalizedFinding] = []
    passed_findings: list[NormalizedFinding] = []
    summary_data = {
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "parsing_errors": 0,
        "resource_count": 0,
        "checkov_version": None,
    }

    # Normalize data container to a list of report objects
    reports: list[dict[str, Any]] = []
    if isinstance(data, list):
        reports = [item for item in data if isinstance(item, dict)]
    elif isinstance(data, dict):
        reports = [data]
    else:
        raise MalformedOutputError(f"Unexpected top-level JSON type: {type(data)}")

    for report in reports:
        # Extract summary block
        rep_summary = report.get("summary", {})
        if isinstance(rep_summary, dict):
            for k in ["passed", "failed", "skipped", "parsing_errors", "resource_count"]:
                summary_data[k] += int(rep_summary.get(k, 0))
            if not summary_data["checkov_version"] and rep_summary.get("checkov_version"):
                summary_data["checkov_version"] = str(rep_summary["checkov_version"])

        # Extract results block
        rep_results = report.get("results", {})
        if isinstance(rep_results, dict):
            # Parse failed checks
            for raw_check in rep_results.get("failed_checks", []):
                finding = _normalize_finding(raw_check, default_status="FAILED")
                if finding:
                    failed_findings.append(finding)

            # Parse passed checks
            for raw_check in rep_results.get("passed_checks", []):
                finding = _normalize_finding(raw_check, default_status="PASSED")
                if finding:
                    passed_findings.append(finding)

    # Ensure summary totals reflect parsed items if summary block was missing
    if summary_data["failed"] == 0 and failed_findings:
        summary_data["failed"] = len(failed_findings)
    if summary_data["passed"] == 0 and passed_findings:
        summary_data["passed"] = len(passed_findings)

    return ScanResult(
        success=True,
        target_path=target_path_str,
        summary=ScanSummary(**summary_data),
        findings=failed_findings,
        passed_checks=passed_findings,
        error_message=None,
    )


def _normalize_finding(raw: dict[str, Any], default_status: str = "FAILED") -> Optional[NormalizedFinding]:
    """Helper to convert a single raw Checkov check dict into NormalizedFinding."""
    if not isinstance(raw, dict):
        return None

    check_id = str(raw.get("check_id") or "UNKNOWN_CHECK")
    check_name = str(raw.get("check_name") or check_id)
    resource_id = str(raw.get("resource") or raw.get("resource_address") or "unknown_resource")
    file_path = str(raw.get("repo_file_path") or raw.get("file_path") or "")
    file_abs_path = str(raw.get("file_abs_path")) if raw.get("file_abs_path") else None

    # Line range normalization
    raw_lines = raw.get("file_line_range")
    line_range: list[int] = []
    if isinstance(raw_lines, list) and len(raw_lines) >= 2:
        try:
            line_range = [int(raw_lines[0]), int(raw_lines[1])]
        except (ValueError, TypeError):
            line_range = []

    # Severity normalization
    raw_severity = raw.get("severity")
    severity = "UNSPECIFIED"
    if raw_severity:
        severity = str(raw_severity).strip().upper()

    guideline = raw.get("guideline")
    if guideline is not None:
        guideline = str(guideline)

    category = raw.get("bc_category")
    if category is not None:
        category = str(category)

    code_block = raw.get("code_block")
    if not isinstance(code_block, list):
        code_block = None

    check_res = raw.get("check_result", {})
    status = default_status
    if isinstance(check_res, dict) and check_res.get("result"):
        status = str(check_res["result"]).upper()

    return NormalizedFinding(
        check_id=check_id,
        title=check_name,
        resource_id=resource_id,
        file_path=file_path,
        file_abs_path=file_abs_path,
        line_range=line_range,
        severity=severity,
        guideline=guideline,
        status=status,
        category=category,
        code_block=code_block,
    )


# ---------------------------------------------------------------------------
# Checkov Scanner Engine
# ---------------------------------------------------------------------------

class CheckovScanner:
    """
    Subprocess-safe Checkov scanner with path validation, timeout enforcement,
    and structured JSON result generation.
    """

    def __init__(
        self,
        allowed_base_dir: Optional[Union[str, Path]] = None,
        timeout_seconds: int = 120,
        python_executable: Optional[str] = None,
    ):
        self.allowed_base_dir = (
            Path(allowed_base_dir).resolve() if allowed_base_dir else None
        )
        self.timeout_seconds = timeout_seconds
        self.python_executable = python_executable or sys.executable

    def scan(self, target_path: Union[str, Path]) -> ScanResult:
        """
        Executes Checkov against a validated local file or directory.

        Guarantees:
        - Never calls 'terraform apply' or cloud APIs.
        - Uses argument lists in subprocess.run (shell=False).
        - Distinguishes scanner failure from zero-finding successes.
        """
        start_time = time.perf_counter()

        # Step 1: Validate Path
        try:
            resolved_target = validate_target_path(
                target_path, allowed_base_dir=self.allowed_base_dir
            )
        except InvalidPathError as err:
            logger.error(f"Path validation failed: {err}")
            return ScanResult(
                success=False,
                target_path=str(target_path),
                error_message=str(err),
                scan_duration_seconds=time.perf_counter() - start_time,
            )

        # Step 2: Build argument list
        target_flag = "-f" if resolved_target.is_file() else "-d"
        cmd = [
            self.python_executable,
            "-m",
            "checkov.main",
            "--framework",
            "terraform",
            target_flag,
            str(resolved_target),
            "--output",
            "json",
            "--soft-fail",
        ]

        # Step 3: Execute safe subprocess
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=self.timeout_seconds,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            duration = time.perf_counter() - start_time
            msg = f"Checkov scan timed out after {self.timeout_seconds} seconds."
            logger.error(msg)
            return ScanResult(
                success=False,
                target_path=str(resolved_target),
                error_message=msg,
                scan_duration_seconds=duration,
            )
        except FileNotFoundError as exc:
            duration = time.perf_counter() - start_time
            msg = f"Checkov or Python interpreter not found: {exc}"
            logger.error(msg)
            return ScanResult(
                success=False,
                target_path=str(resolved_target),
                error_message=msg,
                scan_duration_seconds=duration,
            )
        except Exception as exc:
            duration = time.perf_counter() - start_time
            msg = f"Subprocess execution failed: {exc}"
            logger.error(msg)
            return ScanResult(
                success=False,
                target_path=str(resolved_target),
                error_message=msg,
                scan_duration_seconds=duration,
            )

        duration = time.perf_counter() - start_time

        # Step 4: Handle nonzero exit codes
        # With --soft-fail, nonzero indicates CLI or syntax execution crashes
        if proc.returncode != 0 and not proc.stdout.strip():
            stderr_preview = proc.stderr.strip()[:400] if proc.stderr else "Unknown error"
            msg = f"Checkov failed with exit code {proc.returncode}: {stderr_preview}"
            logger.error(msg)
            return ScanResult(
                success=False,
                target_path=str(resolved_target),
                error_message=msg,
                scan_duration_seconds=duration,
            )

        # Step 5: Parse JSON Output
        try:
            scan_result = parse_checkov_output(proc.stdout, target_path_str=str(resolved_target))
            scan_result.scan_duration_seconds = duration
            return scan_result
        except MalformedOutputError as exc:
            logger.error(f"Failed to parse Checkov output: {exc}")
            return ScanResult(
                success=False,
                target_path=str(resolved_target),
                error_message=str(exc),
                scan_duration_seconds=duration,
            )


# ---------------------------------------------------------------------------
# Convenience Function
# ---------------------------------------------------------------------------

def scan_terraform(
    target_path: Union[str, Path],
    allowed_base_dir: Optional[Union[str, Path]] = None,
    timeout_seconds: int = 120,
) -> ScanResult:
    """
    Convenience wrapper to scan a Terraform file or directory.
    """
    scanner = CheckovScanner(
        allowed_base_dir=allowed_base_dir,
        timeout_seconds=timeout_seconds,
    )
    return scanner.scan(target_path)
