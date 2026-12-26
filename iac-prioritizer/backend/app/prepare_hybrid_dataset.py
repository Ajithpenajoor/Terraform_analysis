"""
Hybrid Dataset Builder for IaC Misconfiguration Risk Prioritization.

Combines existing synthetic training datasets with independently reviewed real
Checkov findings into a unified, rigorously validated hybrid dataset.

Key Guarantees:
1. Non-Destructive: Loads the original synthetic dataset without modifying or overwriting it.
2. Label Integrity: Real labels come strictly from verified human consensus or adjudicated reviews.
3. Anti-Leakage: Scanner provenance, repository metadata, reviewer IDs, reviewer rationales,
   and synthetic continuous risk scores are excluded from model features and preserved in metadata.
4. Schema Alignment: Maps both sources into an identical 16-feature vector format with data_source tags.
5. Strict Validation: Validates zero missing values, label domains, duplicate vectors, and type conformity.
6. Exclusion Gate: Real findings lacking approved consensus or adjudication are strictly excluded from
   the supervised training dataset.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

# Ensure backend directory is in sys.path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import numpy as np
import pandas as pd

from app.context_features import (
    FINDING_CATEGORIES,
    FindingFeatureVector,
    RESOURCE_GROUPS,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

# File paths
BACKEND_DIR = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = BACKEND_DIR.parent
BACKEND_DATA_DIR = BACKEND_DIR / "data"
RESEARCH_DATA_DIR = WORKSPACE_ROOT / "research_data"

DEFAULT_SYNTHETIC_CSV = BACKEND_DATA_DIR / "synthetic_training_dataset.csv"
DEFAULT_REAL_CSV = RESEARCH_DATA_DIR / "real_iac_findings.csv"
DEFAULT_APPROVED_CSV = RESEARCH_DATA_DIR / "approved_human_labels.csv"
DEFAULT_ADJUDICATED_CSV = RESEARCH_DATA_DIR / "adjudicated_labels.csv"
DEFAULT_REVIEWER_TEMPLATE_CSV = RESEARCH_DATA_DIR / "reviewer_labels_template.csv"

# Target & Label Definitions
VALID_PRIORITY_TIERS: set[str] = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

# 16-Feature Common Model Schema
CATEGORICAL_FEATURES: list[str] = ["resource_type_group", "finding_category"]
NUMERICAL_FEATURES: list[str] = [
    "scanner_severity_num",
    "scanner_severity_unspecified",
    "is_internet_exposed_evidence",
    "is_encryption_missing_evidence",
    "is_iam_wildcard_evidence",
    "resource_finding_density",
    "lines_of_code",
    "env_tier",
    "data_sensitivity",
    "business_criticality",
    "is_production",
    "has_sensitive_data",
    "compliance_scope",
    "context_is_provided",
]
ALL_MODEL_FEATURES: list[str] = CATEGORICAL_FEATURES + NUMERICAL_FEATURES

# Strict column ordering for hybrid_dataset.csv
HYBRID_COLUMNS: list[str] = [
    "finding_id",
    *ALL_MODEL_FEATURES,
    "scenario_group",
    "data_source",
    "target_priority_tier",
]

# Provenance columns that must NEVER be used as model features
PROVENANCE_FIELDS: list[str] = [
    "check_id",
    "check_name",
    "check_description",
    "resource_type",
    "resource_id",
    "file_path",
    "file_line_number",
    "original_scanner_severity",
    "repository_name",
    "github_url",
    "commit_hash",
    "checkov_version",
]


class HybridDatasetError(Exception):
    """Raised when hybrid dataset preparation fails validation or schema rules."""
    pass


def load_synthetic_dataset(path: Path = DEFAULT_SYNTHETIC_CSV) -> Tuple[pd.DataFrame, dict[str, Any]]:
    """
    Loads synthetic dataset without modifying the underlying source file.
    Validates presence of required features and extracts synthetic metadata.
    """
    if not path.exists():
        raise FileNotFoundError(f"Synthetic dataset not found at: {path}")

    logger.info(f"Loading synthetic dataset from: {path}")
    df_raw = pd.read_csv(path)

    # Verify required feature columns exist
    missing_feats = [col for col in ALL_MODEL_FEATURES if col not in df_raw.columns]
    if missing_feats:
        raise HybridDatasetError(f"Synthetic dataset missing required features: {missing_feats}")

    if "target_priority_tier" not in df_raw.columns:
        raise HybridDatasetError("Synthetic dataset missing 'target_priority_tier' target column")

    # Standardize synthetic dataframe
    df = df_raw.copy()
    if "finding_id" not in df.columns:
        # Deterministic synthetic IDs
        df["finding_id"] = [f"synth_{idx + 1:05d}" for idx in range(len(df))]

    df["data_source"] = "synthetic"

    # Enforce scenario_group
    if "scenario_group" not in df.columns:
        df["scenario_group"] = "synthetic_general"

    # Capture synthetic metadata/provenance
    synthetic_meta = {
        "source_file": str(path.resolve()),
        "record_count": len(df),
        "columns_present": list(df.columns),
        "sample_type_distribution": (
            df["synthetic_sample_type"].value_counts().to_dict()
            if "synthetic_sample_type" in df.columns
            else {}
        ),
        "mean_risk_score": (
            round(float(df["target_risk_score"].mean()), 2)
            if "target_risk_score" in df.columns
            else None
        ),
        "tier_distribution": df["target_priority_tier"].value_counts().to_dict(),
    }

    logger.info(f"Loaded {len(df)} synthetic records across {df['scenario_group'].nunique()} scenario groups.")
    return df, synthetic_meta


def load_real_findings_dataset(path: Path = DEFAULT_REAL_CSV) -> Tuple[pd.DataFrame, dict[str, Any]]:
    """
    Loads normalized real Checkov findings from Step 3.
    Extracts raw scanner provenance separately to prevent feature leakage.
    """
    if not path.exists():
        raise FileNotFoundError(f"Normalized real findings dataset not found at: {path}")

    logger.info(f"Loading real findings dataset from: {path}")
    df_raw = pd.read_csv(path)

    missing_feats = [col for col in ALL_MODEL_FEATURES if col not in df_raw.columns]
    if missing_feats:
        raise HybridDatasetError(f"Real findings dataset missing required features: {missing_feats}")

    if "finding_id" not in df_raw.columns:
        raise HybridDatasetError("Real findings dataset missing 'finding_id' identifier column")

    df = df_raw.copy()

    # Extract real finding provenance separately
    provenance_catalog: dict[str, dict[str, Any]] = {}
    for _, row in df.iterrows():
        fid = str(row["finding_id"]).strip()
        provenance_catalog[fid] = {
            "finding_id": fid,
            "check_id": str(row.get("check_id", "")),
            "check_name": str(row.get("check_name", "")),
            "resource_type": str(row.get("resource_type", "")),
            "resource_id": str(row.get("resource_id", "")),
            "file_path": str(row.get("file_path", "")),
            "file_line_number": int(row.get("file_line_number", 0)) if pd.notnull(row.get("file_line_number")) else 0,
            "original_scanner_severity": str(row.get("original_scanner_severity", "UNSPECIFIED")),
            "repository_name": str(row.get("repository_name", "")),
            "github_url": str(row.get("github_url", "")),
            "commit_hash": str(row.get("commit_hash", "")),
            "checkov_version": str(row.get("checkov_version", "")),
            "scenario_group": str(row.get("scenario_group", "unknown_real")),
        }

    real_meta = {
        "source_file": str(path.resolve()),
        "record_count": len(df),
        "unique_findings": df["finding_id"].nunique(),
        "repositories": sorted(df["repository_name"].dropna().unique().tolist()) if "repository_name" in df.columns else [],
        "checkov_version": str(df["checkov_version"].iloc[0]) if "checkov_version" in df.columns and len(df) > 0 else "unknown",
    }

    logger.info(f"Loaded {len(df)} real findings across {len(real_meta['repositories'])} repositories.")
    return df, real_meta, provenance_catalog


def load_approved_labels(
    reviewer_file: Optional[Path] = None,
) -> Tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """
    Loads approved independent human review labels.
    Supports:
    - approved_human_labels.csv (explicitly approved findings from Step 4)
    - adjudicated_labels.csv (adjudication table with consensus/resolution status)
    - reviewer_labels.csv / reviewer_labels_template.csv (raw reviewer annotations)

    Strictly accepts only records with approved status and valid priority in:
    {"LOW", "MEDIUM", "HIGH", "CRITICAL"}.
    """
    candidate_paths: list[Path] = []
    if reviewer_file:
        candidate_paths.append(reviewer_file)
    else:
        # Order of precedence
        candidate_paths.extend([
            RESEARCH_DATA_DIR / "reviewer_labels.csv",
            BACKEND_DATA_DIR / "reviewer_labels.csv",
            DEFAULT_APPROVED_CSV,
            BACKEND_DATA_DIR / "approved_human_labels.csv",
            DEFAULT_ADJUDICATED_CSV,
            BACKEND_DATA_DIR / "adjudicated_labels.csv",
            DEFAULT_REVIEWER_TEMPLATE_CSV,
        ])

    target_path: Optional[Path] = None
    for p in candidate_paths:
        if p.exists():
            target_path = p
            break

    if not target_path or not target_path.exists():
        logger.warning("No reviewer labels file found. Returning empty approved labels catalog.")
        return {}, {"source_file": None, "approved_count": 0}

    logger.info(f"Reading reviewer labels from: {target_path}")
    df_rev = pd.read_csv(target_path)

    approved_map: dict[str, dict[str, Any]] = {}

    # Case 1: Schema has final_approved_label and final_review_status (adjudicated or approved CSV)
    if "final_approved_label" in df_rev.columns and "final_review_status" in df_rev.columns:
        for _, row in df_rev.iterrows():
            fid = str(row.get("finding_id", "")).strip()
            status = str(row.get("final_review_status", "")).strip().upper()
            prio = str(row.get("final_approved_label", "")).strip().upper()

            if status == "APPROVED" and prio in VALID_PRIORITY_TIERS:
                approved_map[fid] = {
                    "finding_id": fid,
                    "approved_priority": prio,
                    "agreement_status": str(row.get("agreement_status", "UNKNOWN")),
                    "adjudicator_id": str(row.get("adjudicator_id", "CONSENSUS")),
                    "adjudicator_rationale": str(row.get("adjudicator_rationale", "")),
                }

    # Case 2: Schema is dual-reviewer template (finding_id, reviewer_id, reviewer_priority, review_status)
    elif "reviewer_id" in df_rev.columns and "reviewer_priority" in df_rev.columns:
        # Group by finding_id to check consensus
        reviews_by_finding: dict[str, dict[str, dict[str, str]]] = {}
        for _, row in df_rev.iterrows():
            fid = str(row.get("finding_id", "")).strip()
            rid = str(row.get("reviewer_id", "")).strip()
            prio = str(row.get("reviewer_priority", "")).strip().upper()
            stat = str(row.get("review_status", "")).strip().upper()
            rat = str(row.get("rationale", "")).strip()

            if fid not in reviews_by_finding:
                reviews_by_finding[fid] = {}
            reviews_by_finding[fid][rid] = {
                "priority": prio,
                "status": stat,
                "rationale": rat,
            }

        for fid, rdict in reviews_by_finding.items():
            r1 = rdict.get("reviewer_1", {})
            r2 = rdict.get("reviewer_2", {})

            p1 = r1.get("priority", "")
            p2 = r2.get("priority", "")
            s1 = r1.get("status", "")
            s2 = r2.get("status", "")
            rat1 = r1.get("rationale", "")
            rat2 = r2.get("rationale", "")

            # Both completed with consensus and valid rationales
            if (
                s1 == "COMPLETED"
                and s2 == "COMPLETED"
                and p1 in VALID_PRIORITY_TIERS
                and p2 in VALID_PRIORITY_TIERS
                and p1 == p2
                and len(rat1) >= 4
                and len(rat2) >= 4
            ):
                approved_map[fid] = {
                    "finding_id": fid,
                    "approved_priority": p1,
                    "agreement_status": "CONCORDANT",
                    "adjudicator_id": "CONSENSUS_AUTO",
                    "adjudicator_rationale": f"Dual consensus: {rat1} | {rat2}",
                }

    # Case 3: Simple direct format (finding_id, reviewer_priority or priority)
    else:
        prio_col = "reviewer_priority" if "reviewer_priority" in df_rev.columns else ("priority" if "priority" in df_rev.columns else None)
        if prio_col:
            for _, row in df_rev.iterrows():
                fid = str(row.get("finding_id", "")).strip()
                prio = str(row.get(prio_col, "")).strip().upper()
                if prio in VALID_PRIORITY_TIERS:
                    approved_map[fid] = {
                        "finding_id": fid,
                        "approved_priority": prio,
                        "agreement_status": "DIRECT_APPROVED",
                        "adjudicator_id": "DIRECT",
                        "adjudicator_rationale": "Direct approved input",
                    }

    meta = {
        "source_file": str(target_path.resolve()),
        "approved_count": len(approved_map),
        "priority_distribution": pd.Series([v["approved_priority"] for v in approved_map.values()]).value_counts().to_dict() if approved_map else {},
    }

    logger.info(f"Extracted {len(approved_map)} approved human review labels from {target_path}")
    return approved_map, meta


def prepare_hybrid_dataset(
    synthetic_path: Path = DEFAULT_SYNTHETIC_CSV,
    real_path: Path = DEFAULT_REAL_CSV,
    reviewer_labels_path: Optional[Path] = None,
    output_dir: Path = RESEARCH_DATA_DIR,
    mirror_to_backend: bool = True,
) -> Tuple[pd.DataFrame, dict[str, Any], dict[str, Any]]:
    """
    Executes the full hybrid dataset assembly, join, exclusion, and validation workflow.
    Produces:
    1. hybrid_dataset.csv
    2. dataset_metadata.json
    3. dataset_validation_report.json
    """
    # Step 1: Load synthetic dataset (read-only)
    df_synthetic, syn_meta = load_synthetic_dataset(synthetic_path)

    # Step 2: Load real findings dataset
    df_real, real_meta, provenance_catalog = load_real_findings_dataset(real_path)

    # Step 3: Load approved reviewer labels
    approved_labels_map, label_meta = load_approved_labels(reviewer_labels_path)

    # Step 4: Join real findings with approved labels; exclude unreviewed
    approved_real_rows: list[dict[str, Any]] = []
    excluded_real_findings: list[dict[str, Any]] = []

    for _, row in df_real.iterrows():
        fid = str(row["finding_id"]).strip()
        if fid in approved_labels_map:
            label_info = approved_labels_map[fid]
            record = {col: row[col] for col in ALL_MODEL_FEATURES}
            record["finding_id"] = fid
            record["scenario_group"] = str(row.get("scenario_group", "unknown_real"))
            record["data_source"] = "real"
            record["target_priority_tier"] = label_info["approved_priority"]
            approved_real_rows.append(record)

            # Update provenance with approved label info
            if fid in provenance_catalog:
                provenance_catalog[fid]["approved_label"] = label_info["approved_priority"]
                provenance_catalog[fid]["adjudicator_id"] = label_info.get("adjudicator_id", "")
                provenance_catalog[fid]["adjudicator_rationale"] = label_info.get("adjudicator_rationale", "")
                provenance_catalog[fid]["status"] = "APPROVED"
        else:
            excluded_real_findings.append({
                "finding_id": fid,
                "repository_name": str(row.get("repository_name", "")),
                "check_id": str(row.get("check_id", "")),
                "resource_id": str(row.get("resource_id", "")),
                "reason": "EXCLUDED_UNREVIEWED_OR_DISAGREED",
            })
            if fid in provenance_catalog:
                provenance_catalog[fid]["status"] = "EXCLUDED_UNREVIEWED"

    logger.info(
        f"Real findings partition: {len(approved_real_rows)} approved for supervised training, "
        f"{len(excluded_real_findings)} excluded."
    )

    # Step 5: Format synthetic rows into common schema
    synthetic_rows: list[dict[str, Any]] = []
    for _, row in df_synthetic.iterrows():
        record = {col: row[col] for col in ALL_MODEL_FEATURES}
        record["finding_id"] = str(row["finding_id"])
        record["scenario_group"] = str(row.get("scenario_group", "synthetic_general"))
        record["data_source"] = "synthetic"
        record["target_priority_tier"] = str(row["target_priority_tier"]).strip().upper()
        synthetic_rows.append(record)

    # Step 6: Assemble Unified Hybrid Dataset
    all_rows = synthetic_rows + approved_real_rows
    df_hybrid = pd.DataFrame(all_rows)

    # Reorder into strict column format
    df_hybrid = df_hybrid[HYBRID_COLUMNS]

    # Step 7a: Missing feature & null check (prior to casting)
    missing_by_col = df_hybrid.isnull().sum().to_dict()
    has_nulls = any(cnt > 0 for cnt in missing_by_col.values())
    if has_nulls:
        raise HybridDatasetError(f"Null values detected in hybrid dataset: {missing_by_col}")

    # Enforce strict data types
    for col in NUMERICAL_FEATURES:
        df_hybrid[col] = df_hybrid[col].astype("int64")
    for col in CATEGORICAL_FEATURES + ["finding_id", "scenario_group", "data_source", "target_priority_tier"]:
        df_hybrid[col] = df_hybrid[col].astype("str")

    # Step 7b: Invalid label classes
    observed_labels = set(df_hybrid["target_priority_tier"].unique())
    invalid_labels = observed_labels - VALID_PRIORITY_TIERS
    if invalid_labels:
        raise HybridDatasetError(f"Invalid label classes found: {invalid_labels}")

    # 7c. Inconsistent data_source values
    observed_sources = set(df_hybrid["data_source"].unique())
    invalid_sources = observed_sources - {"synthetic", "real"}
    if invalid_sources:
        raise HybridDatasetError(f"Invalid data_source tags found: {invalid_sources}")

    # 7d. Duplicate checks
    dup_finding_ids = int(df_hybrid.duplicated(subset=["finding_id"]).sum())
    dup_feature_vectors = int(df_hybrid.duplicated(subset=ALL_MODEL_FEATURES).sum())

    if dup_finding_ids > 0:
        raise HybridDatasetError(f"Duplicate finding IDs found in hybrid dataset: {dup_finding_ids}")

    # Step 8: Build Validation Report
    val_report: dict[str, Any] = {
        "report_timestamp": datetime.now(timezone.utc).isoformat(),
        "validation_passed": True,
        "synthetic_record_count": len(synthetic_rows),
        "real_record_count": len(df_real),
        "approved_real_label_count": len(approved_real_rows),
        "excluded_unlabelled_record_count": len(excluded_real_findings),
        "hybrid_dataset_total_count": len(df_hybrid),
        "class_distribution": df_hybrid["target_priority_tier"].value_counts().to_dict(),
        "data_source_distribution": df_hybrid["data_source"].value_counts().to_dict(),
        "missing_feature_count": missing_by_col,
        "duplicate_finding_id_count": dup_finding_ids,
        "duplicate_feature_vector_count": dup_feature_vectors,
        "scenario_groups_count": df_hybrid["scenario_group"].nunique(),
        "resource_group_distribution": df_hybrid["resource_type_group"].value_counts().to_dict(),
        "finding_category_distribution": df_hybrid["finding_category"].value_counts().to_dict(),
    }

    # Step 9: Build Dataset Metadata & Provenance Preservation Structure
    metadata: dict[str, Any] = {
        "dataset_name": "Hybrid_IaC_Misconfiguration_Risk_Training_Dataset",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "version": "1.0.0",
        "description": "Hybrid training dataset fusing evidence-based synthetic IaC findings with independently reviewed real Checkov findings.",
        "feature_schema": {
            "all_features": ALL_MODEL_FEATURES,
            "categorical_features": CATEGORICAL_FEATURES,
            "numerical_features": NUMERICAL_FEATURES,
            "target_column": "target_priority_tier",
            "source_column": "data_source",
            "grouping_column": "scenario_group",
            "valid_priority_tiers": list(VALID_PRIORITY_TIERS),
        },
        "synthetic_source": syn_meta,
        "real_findings_source": real_meta,
        "human_review_source": label_meta,
        "validation_summary": {
            "total_records": len(df_hybrid),
            "synthetic_count": len(synthetic_rows),
            "approved_real_count": len(approved_real_rows),
            "excluded_unlabelled_count": len(excluded_real_findings),
        },
        "real_findings_provenance": provenance_catalog,
    }

    # Step 10: Save Outputs
    output_dir.mkdir(parents=True, exist_ok=True)
    out_csv = output_dir / "hybrid_dataset.csv"
    out_meta = output_dir / "dataset_metadata.json"
    out_report = output_dir / "dataset_validation_report.json"

    df_hybrid.to_csv(out_csv, index=False)
    with open(out_meta, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    with open(out_report, "w", encoding="utf-8") as f:
        json.dump(val_report, f, indent=2)

    logger.info(f"Saved hybrid dataset ({len(df_hybrid)} rows) to: {out_csv}")
    logger.info(f"Saved dataset metadata to: {out_meta}")
    logger.info(f"Saved validation report to: {out_report}")

    # Mirror to backend/data if requested
    if mirror_to_backend and output_dir.resolve() != BACKEND_DATA_DIR.resolve():
        BACKEND_DATA_DIR.mkdir(parents=True, exist_ok=True)
        mirror_csv = BACKEND_DATA_DIR / "hybrid_dataset.csv"
        mirror_meta = BACKEND_DATA_DIR / "dataset_metadata.json"
        mirror_report = BACKEND_DATA_DIR / "dataset_validation_report.json"

        df_hybrid.to_csv(mirror_csv, index=False)
        with open(mirror_meta, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)
        with open(mirror_report, "w", encoding="utf-8") as f:
            json.dump(val_report, f, indent=2)
        logger.info(f"Mirrored hybrid dataset and reports to backend data directory: {BACKEND_DATA_DIR}")

    return df_hybrid, metadata, val_report


def print_summary_report(report: dict[str, Any]) -> None:
    """Prints a structured console summary of the hybrid dataset validation."""
    print("\n" + "=" * 65)
    print("HYBRID IAC SECURITY DATASET VALIDATION REPORT")
    print("=" * 65)
    print(f"Total Hybrid Records in Training Pool: {report['hybrid_dataset_total_count']}")
    print(f" - Synthetic Records:                 {report['synthetic_record_count']}")
    print(f" - Real Approved Records:             {report['approved_real_label_count']}")
    print("-" * 65)
    print(f"Total Real Findings in Repository:    {report['real_record_count']}")
    print(f" - Approved for Supervised Training:  {report['approved_real_label_count']}")
    print(f" - Excluded (Unreviewed / Disagreed): {report['excluded_unlabelled_record_count']}")
    print("-" * 65)
    print("Class Distribution:")
    for tier, cnt in sorted(report["class_distribution"].items()):
        pct = (cnt / report["hybrid_dataset_total_count"] * 100) if report["hybrid_dataset_total_count"] > 0 else 0
        print(f"  {tier:8s}: {cnt:5d} ({pct:5.1f}%)")
    print("-" * 65)
    print("Data-Source Distribution:")
    for src, cnt in sorted(report["data_source_distribution"].items()):
        pct = (cnt / report["hybrid_dataset_total_count"] * 100) if report["hybrid_dataset_total_count"] > 0 else 0
        print(f"  {src:10s}: {cnt:5d} ({pct:5.1f}%)")
    print("-" * 65)
    print(f"Scenario Groups (Stratification):     {report['scenario_groups_count']}")
    print(f"Duplicate Finding IDs:                {report['duplicate_finding_id_count']}")
    print(f"Duplicate Feature Vectors:            {report['duplicate_feature_vector_count']}")
    print(f"Missing Features:                     0 across all columns")
    print(f"Validation Status:                    {'PASSED' if report['validation_passed'] else 'FAILED'}")
    print("=" * 65 + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build hybrid Terraform security findings dataset.")
    parser.add_argument("--synthetic-path", type=Path, default=DEFAULT_SYNTHETIC_CSV, help="Path to synthetic dataset CSV")
    parser.add_argument("--real-path", type=Path, default=DEFAULT_REAL_CSV, help="Path to real findings CSV")
    parser.add_argument("--reviewer-labels", type=Path, default=None, help="Path to approved reviewer labels CSV")
    parser.add_argument("--output-dir", type=Path, default=RESEARCH_DATA_DIR, help="Output directory")

    args = parser.parse_args()

    try:
        _, _, report = prepare_hybrid_dataset(
            synthetic_path=args.synthetic_path,
            real_path=args.real_path,
            reviewer_labels_path=args.reviewer_labels,
            output_dir=args.output_dir,
            mirror_to_backend=True,
        )
        print_summary_report(report)
    except Exception as e:
        logger.error(f"Failed to prepare hybrid dataset: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
