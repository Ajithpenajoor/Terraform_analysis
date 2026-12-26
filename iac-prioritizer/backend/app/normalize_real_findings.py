"""
Normalize Real Checkov Findings into Existing Model Feature Schema.

Reads raw Checkov scan outputs from collected Terraform repositories,
extracts failed security checks, normalizes them into the strict 16-feature
schema (FindingFeatureVector), preserves original scanner provenance metadata,
and saves the output to real_iac_findings.csv.
"""

from __future__ import annotations

import csv
import hashlib
import json
import logging
from pathlib import Path
import re
import shutil
import sys
from typing import Any, Dict, List, Optional, Tuple

# Add backend to sys.path so app modules import cleanly
BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.context_features import (
    CRITICALITY_MAP,
    DATA_SENSITIVITY_MAP,
    ENV_TIER_MAP,
    FINDING_CATEGORIES,
    FindingFeatureVector,
    RESOURCE_GROUPS,
    SEVERITY_MAP,
    FeatureExtractor,
    ResourceContext,
)
from app.scanner import NormalizedFinding

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("normalize_real_findings")

PROJECT_ROOT = BACKEND_DIR.parent
RESEARCH_DATA_DIR = PROJECT_ROOT / "research_data"
RAW_RESULTS_DIR = RESEARCH_DATA_DIR / "raw_checkov_results"
MANIFEST_CSV = RAW_RESULTS_DIR / "scan_summary_manifest.csv"
OUTPUT_CSV = RESEARCH_DATA_DIR / "real_iac_findings.csv"
OUTPUT_META = RESEARCH_DATA_DIR / "real_iac_findings.meta.json"
BACKEND_DATA_DIR = BACKEND_DIR / "data"


def generate_finding_id(
    repo_name: str,
    file_path: str,
    resource_id: str,
    check_id: str,
    start_line: int,
    end_line: int,
) -> str:
    """Generates a deterministic unique hash identifier for each finding."""
    raw_str = f"{repo_name}::{file_path}::{resource_id}::{check_id}::{start_line}::{end_line}"
    return hashlib.sha256(raw_str.encode("utf-8")).hexdigest()[:16]


def normalize_all_findings() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Main extraction and normalization loop.
    Returns: (normalized_records, validation_metadata)
    """
    extractor = FeatureExtractor()

    if not MANIFEST_CSV.exists():
        raise FileNotFoundError(f"Scan summary manifest not found: {MANIFEST_CSV}")

    with open(MANIFEST_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        manifest_entries = list(reader)

    raw_total_failed_checks = 0
    extracted_findings_raw: list[dict[str, Any]] = []

    # Step 1: Ingest all raw failed checks across repositories
    for entry in manifest_entries:
        repo_name = entry["repository_name"]
        repo_url = entry["github_url"]
        commit_hash = entry["commit_hash"]
        checkov_version = entry["checkov_version"]
        raw_json_path = Path(entry["raw_json_path"])

        if not raw_json_path.exists():
            logger.warning(f"Raw JSON output missing: {raw_json_path}")
            continue

        with open(raw_json_path, "r", encoding="utf-8") as f:
            try:
                data = json.load(f)
            except Exception as e:
                logger.error(f"Failed to read JSON from {raw_json_path}: {e}")
                continue

        reports = data if isinstance(data, list) else [data]

        for report in reports:
            results_block = report.get("results", {})
            failed_checks = results_block.get("failed_checks", []) if isinstance(results_block, dict) else []
            raw_total_failed_checks += len(failed_checks)

            for raw_check in failed_checks:
                if not isinstance(raw_check, dict):
                    continue

                check_id = str(raw_check.get("check_id") or "UNKNOWN_CHECK").strip()
                check_name = str(raw_check.get("check_name") or check_id).strip()
                resource_id = str(raw_check.get("resource") or raw_check.get("resource_address") or "unknown_resource").strip()
                resource_type = resource_id.split(".")[0] if "." in resource_id else "unknown_type"
                file_path = str(raw_check.get("repo_file_path") or raw_check.get("file_path") or "unknown_file").replace("\\", "/").strip()

                # Normalize lines
                raw_lines = raw_check.get("file_line_range")
                start_line, end_line = 0, 0
                if isinstance(raw_lines, list) and len(raw_lines) >= 2:
                    try:
                        start_line, end_line = int(raw_lines[0]), int(raw_lines[1])
                    except (ValueError, TypeError):
                        pass

                # Raw severity
                raw_sev = raw_check.get("severity")
                original_severity = str(raw_sev).strip().upper() if raw_sev else "UNSPECIFIED"

                # Description / Guideline
                guideline = raw_check.get("guideline") or raw_check.get("description") or raw_check.get("details") or ""
                category = raw_check.get("bc_category") or ""
                code_block = raw_check.get("code_block")
                if not isinstance(code_block, list):
                    code_block = None

                finding_id = generate_finding_id(
                    repo_name=repo_name,
                    file_path=file_path,
                    resource_id=resource_id,
                    check_id=check_id,
                    start_line=start_line,
                    end_line=end_line,
                )

                norm_finding = NormalizedFinding(
                    check_id=check_id,
                    title=check_name,
                    resource_id=resource_id,
                    file_path=file_path,
                    line_range=[start_line, end_line],
                    severity=original_severity,
                    guideline=str(guideline) if guideline else None,
                    status="FAILED",
                    category=str(category) if category else None,
                    code_block=code_block,
                )

                extracted_findings_raw.append({
                    "finding_id": finding_id,
                    "repository_name": repo_name,
                    "github_url": repo_url,
                    "commit_hash": commit_hash,
                    "checkov_version": checkov_version,
                    "resource_type": resource_type,
                    "normalized_finding": norm_finding,
                    "start_line": start_line,
                    "end_line": end_line,
                    "guideline": guideline,
                })

    logger.info(f"Ingested {len(extracted_findings_raw)} raw failed checks from {len(manifest_entries)} repositories.")

    # Step 2: Deduplication Detection
    # Identify unique keys based on (repository_name, file_path, resource_id, check_id, start_line, end_line)
    seen_keys: set[tuple[str, str, str, str, int, int]] = set()
    unique_items: list[dict[str, Any]] = []
    duplicate_count = 0

    for item in extracted_findings_raw:
        nf = item["normalized_finding"]
        dedup_key = (
            item["repository_name"],
            nf.file_path,
            nf.resource_id,
            nf.check_id,
            item["start_line"],
            item["end_line"],
        )
        if dedup_key in seen_keys:
            duplicate_count += 1
            logger.debug(f"Duplicate finding detected: {dedup_key}")
            continue
        seen_keys.add(dedup_key)
        unique_items.append(item)

    logger.info(f"Deduplication complete: {duplicate_count} duplicates found. {len(unique_items)} unique findings retained.")

    # Step 3: Compute Resource Finding Density
    # Density represents the number of distinct security violations co-located on the same resource
    density_map: dict[tuple[str, str], int] = {}
    for item in unique_items:
        key = (item["repository_name"], item["normalized_finding"].resource_id)
        density_map[key] = density_map.get(key, 0) + 1

    # Step 4: Map into FindingFeatureVector & assemble final records
    # Preserves unknown context explicitly without assuming production or confidential data
    normalized_records: list[dict[str, Any]] = []

    for item in unique_items:
        nf: NormalizedFinding = item["normalized_finding"]
        repo_name = item["repository_name"]
        res_density = density_map.get((repo_name, nf.resource_id), 1)

        # Context representation for unverified public IaC repositories:
        # env_tier = -1 (unknown)
        # data_sensitivity = -1 (unknown)
        # business_criticality = -1 (unknown)
        # is_production = 0 (false)
        # has_sensitive_data = 0 (false)
        # compliance_scope = 0 (false)
        # context_is_provided = 0 (false)
        unknown_context = ResourceContext(
            environment="unknown",
            data_classification="unknown",
            business_criticality="unknown",
            compliance_scope=False,
            internet_facing="unknown",
            owner_team="unassigned",
        )

        fv: FindingFeatureVector = extractor.extract_single(
            finding=nf,
            context=unknown_context,
            is_context_provided=False,
            resource_density=res_density,
        )

        feature_dict = fv.to_dict()

        # Combine: Feature Vector (for ML) + Traceability Metadata (for audit/evaluation)
        # Identifiers are kept as separate metadata columns and NEVER included in model features
        record = {
            # --- Model Feature Vector (16 Features) ---
            "scanner_severity_num": feature_dict["scanner_severity_num"],
            "scanner_severity_unspecified": feature_dict["scanner_severity_unspecified"],
            "resource_type_group": feature_dict["resource_type_group"],
            "finding_category": feature_dict["finding_category"],
            "is_internet_exposed_evidence": feature_dict["is_internet_exposed_evidence"],
            "is_encryption_missing_evidence": feature_dict["is_encryption_missing_evidence"],
            "is_iam_wildcard_evidence": feature_dict["is_iam_wildcard_evidence"],
            "resource_finding_density": feature_dict["resource_finding_density"],
            "lines_of_code": feature_dict["lines_of_code"],
            "env_tier": feature_dict["env_tier"],
            "data_sensitivity": feature_dict["data_sensitivity"],
            "business_criticality": feature_dict["business_criticality"],
            "is_production": feature_dict["is_production"],
            "has_sensitive_data": feature_dict["has_sensitive_data"],
            "compliance_scope": feature_dict["compliance_scope"],
            "context_is_provided": feature_dict["context_is_provided"],

            # --- Partitioning & Scenario Grouping ---
            "scenario_group": f"{nf.check_id}_{feature_dict['resource_type_group']}",
            "dataset_source": "real_checkov",

            # --- Original Scanner Fields & Provenance Traceability ---
            "finding_id": item["finding_id"],
            "check_id": nf.check_id,
            "check_name": nf.title,
            "check_description": item["guideline"],
            "resource_type": item["resource_type"],
            "resource_id": nf.resource_id,
            "file_path": nf.file_path,
            "file_line_number": item["start_line"],
            "original_scanner_severity": nf.severity,
            "repository_name": item["repository_name"],
            "github_url": item["github_url"],
            "commit_hash": item["commit_hash"],
            "checkov_version": item["checkov_version"],
        }
        normalized_records.append(record)

    # Validation checks
    assert len(normalized_records) == len(unique_items), "Record count mismatch after feature extraction!"

    # Breakdown by severity
    severity_distribution = {}
    for r in normalized_records:
        sev = r["original_scanner_severity"]
        severity_distribution[sev] = severity_distribution.get(sev, 0) + 1

    # Breakdown by resource group
    resource_group_distribution = {}
    for r in normalized_records:
        rg = r["resource_type_group"]
        resource_group_distribution[rg] = resource_group_distribution.get(rg, 0) + 1

    # Breakdown by category
    category_distribution = {}
    for r in normalized_records:
        cat = r["finding_category"]
        category_distribution[cat] = category_distribution.get(cat, 0) + 1

    # Breakdown by repository
    repo_distribution = {}
    for r in normalized_records:
        rn = r["repository_name"]
        repo_distribution[rn] = repo_distribution.get(rn, 0) + 1

    metadata = {
        "dataset_name": "Real_IaC_Checkov_Findings",
        "description": "Normalized real Terraform security findings harvested from public GitHub repositories",
        "total_raw_failed_checks": raw_total_failed_checks,
        "duplicate_findings_detected": duplicate_count,
        "total_normalized_findings": len(normalized_records),
        "deduplication_ratio": round(len(normalized_records) / max(1, raw_total_failed_checks), 4),
        "repository_distribution": repo_distribution,
        "severity_distribution": severity_distribution,
        "resource_group_distribution": resource_group_distribution,
        "category_distribution": category_distribution,
        "unknown_context_encoding": {
            "env_tier": -1,
            "data_sensitivity": -1,
            "business_criticality": -1,
            "is_production": 0,
            "has_sensitive_data": 0,
            "compliance_scope": 0,
            "context_is_provided": 0,
        },
    }

    return normalized_records, metadata


def save_normalized_findings(records: list[dict[str, Any]], metadata: dict[str, Any]) -> None:
    """Writes the normalized CSV and metadata JSON to research_data and backend/data."""
    if not records:
        logger.error("No records to save.")
        return

    fieldnames = list(records[0].keys())

    # 1. Save to research_data/
    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)

    with open(OUTPUT_META, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    logger.info(f"Saved {len(records)} normalized records to: {OUTPUT_CSV}")
    logger.info(f"Saved metadata to: {OUTPUT_META}")

    # 2. Mirror copy to backend/data/ for convenient training access
    backend_csv = BACKEND_DATA_DIR / "real_iac_findings.csv"
    backend_meta = BACKEND_DATA_DIR / "real_iac_findings.meta.json"
    shutil.copy2(OUTPUT_CSV, backend_csv)
    shutil.copy2(OUTPUT_META, backend_meta)
    logger.info(f"Mirrored copy saved to: {backend_csv}")


def main() -> None:
    logger.info("Starting normalization of real Checkov findings...")
    records, metadata = normalize_all_findings()
    save_normalized_findings(records, metadata)
    logger.info("Normalization successfully completed.")


if __name__ == "__main__":
    main()
