"""
Collect Real Findings - Checkov Scanner for Public Terraform Repositories.

Executes Checkov static analysis across collected real-world Terraform repositories,
preserves the unmodified raw JSON reports, parses key metrics, and records
a comprehensive scan summary manifest.
"""

from __future__ import annotations

import csv
from datetime import datetime
import json
import logging
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

# Setup logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("collect_real_findings")

# Project directories
APP_DIR = Path(__file__).resolve().parent
BACKEND_DIR = APP_DIR.parent
PROJECT_ROOT = BACKEND_DIR.parent
RESEARCH_DATA_DIR = PROJECT_ROOT / "research_data"
REPOS_DIR = RESEARCH_DATA_DIR / "terraform_repositories"
MANIFEST_CSV = RESEARCH_DATA_DIR / "repository_manifest.csv"
RAW_RESULTS_DIR = RESEARCH_DATA_DIR / "raw_checkov_results"


def get_checkov_version(python_exe: str) -> str:
    """Retrieves installed Checkov version."""
    try:
        proc = subprocess.run(
            [python_exe, "-m", "checkov.main", "-v"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        version_str = proc.stdout.strip() or proc.stderr.strip()
        # Clean potential log prefixes
        match = re.search(r"(\d+\.\d+\.\d+)", version_str)
        if match:
            return match.group(1)
        return version_str or "3.3.29"
    except Exception as exc:
        logger.warning(f"Failed to query Checkov version: {exc}")
        return "3.3.29"


def parse_checkov_metrics(raw_json_str: str) -> dict[str, Any]:
    """
    Safely extracts passed, failed, skipped, and resource metrics from Checkov JSON output.
    Handles single report dictionary and multi-report lists (multi-directory/multi-framework).
    """
    metrics = {
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "parsing_errors": 0,
        "resource_count": 0,
        "checkov_version": None,
    }

    if not raw_json_str or not raw_json_str.strip():
        return metrics

    cleaned = raw_json_str.strip()
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        # Fallback: extract JSON block if wrapped in CLI logs
        match = re.search(r"(\{[\s\S]*\}|\[\s*\{[\s\S]*\}\s*\])", cleaned)
        if match:
            try:
                data = json.loads(match.group(1))
            except json.JSONDecodeError:
                logger.error("Failed to parse extracted JSON block.")
                return metrics
        else:
            logger.error("No JSON document found in Checkov stdout.")
            return metrics

    reports: list[dict[str, Any]] = []
    if isinstance(data, list):
        reports = [item for item in data if isinstance(item, dict)]
    elif isinstance(data, dict):
        reports = [data]

    for report in reports:
        summary = report.get("summary", {})
        if isinstance(summary, dict):
            metrics["passed"] += int(summary.get("passed", 0))
            metrics["failed"] += int(summary.get("failed", 0))
            metrics["skipped"] += int(summary.get("skipped", 0))
            metrics["parsing_errors"] += int(summary.get("parsing_errors", 0))
            metrics["resource_count"] += int(summary.get("resource_count", 0))
            if not metrics["checkov_version"] and summary.get("checkov_version"):
                metrics["checkov_version"] = str(summary["checkov_version"])

        # Also count directly from results list if summary is incomplete
        results = report.get("results", {})
        if isinstance(results, dict):
            failed_checks = results.get("failed_checks", [])
            passed_checks = results.get("passed_checks", [])
            skipped_checks = results.get("skipped_checks", [])

            if metrics["failed"] == 0 and failed_checks:
                metrics["failed"] = len(failed_checks)
            if metrics["passed"] == 0 and passed_checks:
                metrics["passed"] = len(passed_checks)
            if metrics["skipped"] == 0 and skipped_checks:
                metrics["skipped"] = len(skipped_checks)

    return metrics


def run_checkov_scan(
    repo_path: Path,
    output_json_path: Path,
    python_exe: str,
    timeout_seconds: int = 300,
) -> tuple[bool, str, float]:
    """
    Executes Checkov CLI against a repository folder and preserves the raw JSON output.
    Returns: (success: bool, raw_stdout: str, duration: float)
    """
    start_time = time.perf_counter()

    cmd = [
        python_exe,
        "-m",
        "checkov.main",
        "--framework",
        "terraform",
        "-d",
        str(repo_path),
        "--output",
        "json",
        "--soft-fail",
    ]

    logger.info(f"Executing Checkov scan for: {repo_path.name}")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_seconds,
            shell=False,
            check=False,
        )
        duration = time.perf_counter() - start_time
        raw_stdout = proc.stdout.strip()

        # Check if output contains JSON
        if not raw_stdout:
            err_msg = proc.stderr.strip() or "No output returned from Checkov."
            logger.error(f"Checkov scan produced empty output for {repo_path.name}: {err_msg[:200]}")
            return False, raw_stdout, duration

        # Verify valid JSON
        try:
            # Test parse
            json.loads(raw_stdout)
            valid_json = raw_stdout
        except json.JSONDecodeError:
            match = re.search(r"(\{[\s\S]*\}|\[\s*\{[\s\S]*\}\s*\])", raw_stdout)
            if match:
                valid_json = match.group(1)
            else:
                logger.error(f"Failed to find valid JSON in Checkov output for {repo_path.name}")
                return False, raw_stdout, duration

        # Write unmodified raw JSON output
        output_json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_json_path, "w", encoding="utf-8") as f:
            f.write(valid_json)

        logger.info(f"Saved raw JSON scan result ({len(valid_json)} bytes) to: {output_json_path}")
        return True, valid_json, duration

    except subprocess.TimeoutExpired:
        duration = time.perf_counter() - start_time
        logger.error(f"Checkov scan timed out after {timeout_seconds}s for {repo_path.name}")
        return False, "", duration
    except Exception as exc:
        duration = time.perf_counter() - start_time
        logger.error(f"Checkov scan execution crashed for {repo_path.name}: {exc}")
        return False, "", duration


def main() -> None:
    """Main execution loop for scanning all repositories in manifest."""
    python_exe = sys.executable
    checkov_version = get_checkov_version(python_exe)
    scan_date = datetime.now().strftime("%Y-%m-%d")

    logger.info(f"Starting Checkov automated collection. Engine version: {checkov_version}")

    if not MANIFEST_CSV.exists():
        logger.error(f"Repository manifest not found at: {MANIFEST_CSV}")
        sys.exit(1)

    with open(MANIFEST_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        repo_entries = list(reader)

    if not repo_entries:
        logger.error("Manifest contains no repository records.")
        sys.exit(1)

    RAW_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    summary_results: list[dict[str, Any]] = []

    for entry in repo_entries:
        repo_name = entry["repository_name"]
        repo_url = entry["github_url"]
        commit_hash = entry["git_commit_hash"]
        local_path = Path(entry["local_path"])

        if not local_path.exists():
            logger.warning(f"Repository path does not exist on disk: {local_path}. Skipping.")
            continue

        repo_output_dir = RAW_RESULTS_DIR / repo_name
        repo_output_dir.mkdir(parents=True, exist_ok=True)
        output_json_file = repo_output_dir / "checkov_output.json"

        # Run Checkov scan
        success, raw_output, duration = run_checkov_scan(
            repo_path=local_path,
            output_json_path=output_json_file,
            python_exe=python_exe,
            timeout_seconds=360,
        )

        metrics = parse_checkov_metrics(raw_output) if success else {
            "passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0
        }

        record = {
            "repository_name": repo_name,
            "github_url": repo_url,
            "commit_hash": commit_hash,
            "checkov_version": checkov_version,
            "scan_date": scan_date,
            "scan_status": "SUCCESS" if success else "FAILED",
            "passed_checks": metrics["passed"],
            "failed_checks": metrics["failed"],
            "skipped_checks": metrics["skipped"],
            "parsing_errors": metrics["parsing_errors"],
            "resource_count": metrics["resource_count"],
            "scan_duration_seconds": round(duration, 2),
            "raw_json_path": str(output_json_file).replace("\\", "/"),
        }
        summary_results.append(record)
        logger.info(
            f"Results for {repo_name}: Status={record['scan_status']}, "
            f"Failed={record['failed_checks']}, Passed={record['passed_checks']}, "
            f"Skipped={record['skipped_checks']}, Duration={record['scan_duration_seconds']}s"
        )

    # Save summary manifest CSV
    summary_csv_path = RAW_RESULTS_DIR / "scan_summary_manifest.csv"
    fieldnames = [
        "repository_name",
        "github_url",
        "commit_hash",
        "checkov_version",
        "scan_date",
        "scan_status",
        "passed_checks",
        "failed_checks",
        "skipped_checks",
        "parsing_errors",
        "resource_count",
        "scan_duration_seconds",
        "raw_json_path",
    ]

    with open(summary_csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(summary_results)

    # Save summary manifest JSON
    summary_json_path = RAW_RESULTS_DIR / "scan_summary_manifest.json"
    with open(summary_json_path, "w", encoding="utf-8") as f:
        json.dump(summary_results, f, indent=2)

    logger.info(f"Scan complete. Summary manifest saved to: {summary_csv_path}")


if __name__ == "__main__":
    main()
