"""
Unit Tests for Hybrid Dataset Builder.

Tests:
1. End-to-end join of synthetic and approved real findings.
2. Exclusion of unreviewed or unapproved findings from supervised training pool.
3. Feature schema conformity (16 model features, no leakage of scanner/provenance metadata).
4. Accurate validation reporting (record counts, class distribution, data source distribution).
5. Error handling for corrupted inputs, null values, or invalid priority labels.
"""

import json
from pathlib import Path
import sys
import tempfile

import pandas as pd
import pytest

# Ensure backend directory is in sys.path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.prepare_hybrid_dataset import (
    ALL_MODEL_FEATURES,
    HYBRID_COLUMNS,
    HybridDatasetError,
    prepare_hybrid_dataset,
)
from app.train_model import validate_training_dataset


@pytest.fixture
def sample_synthetic_df():
    """Generates a valid synthetic dataset with >=20 samples per class."""
    rows = []
    tiers = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    for i in range(80):
        rows.append({
            "scanner_severity_num": i % 4,
            "scanner_severity_unspecified": 0,
            "resource_type_group": "s3" if i % 2 == 0 else "iam",
            "finding_category": "public_access" if i % 2 == 0 else "iam_privilege",
            "is_internet_exposed_evidence": 1 if i % 2 == 0 else 0,
            "is_encryption_missing_evidence": 0,
            "is_iam_wildcard_evidence": 1 if i % 2 != 0 else 0,
            "resource_finding_density": 1,
            "lines_of_code": 25,
            "env_tier": 2,
            "data_sensitivity": 2,
            "business_criticality": 2,
            "is_production": 1,
            "has_sensitive_data": 1,
            "compliance_scope": 1,
            "context_is_provided": 1,
            "scenario_group": f"CKV_AWS_{i % 3}_s3",
            "synthetic_sample_type": "standard_synthetic",
            "target_risk_score": 75.5,
            "target_priority_tier": tiers[i % 4],
        })
    return pd.DataFrame(rows)


@pytest.fixture
def sample_real_df():
    """Generates a small valid real findings dataset."""
    rows = []
    for i in range(5):
        fid = f"real_finding_{i + 1}"
        rows.append({
            "scanner_severity_num": 0,
            "scanner_severity_unspecified": 1,
            "resource_type_group": "s3",
            "finding_category": "public_access",
            "is_internet_exposed_evidence": 1,
            "is_encryption_missing_evidence": 0,
            "is_iam_wildcard_evidence": 0,
            "resource_finding_density": 2,
            "lines_of_code": 40,
            "env_tier": -1,
            "data_sensitivity": -1,
            "business_criticality": -1,
            "is_production": 0,
            "has_sensitive_data": 0,
            "compliance_scope": 0,
            "context_is_provided": 0,
            "scenario_group": "CKV_AWS_20_s3",
            "dataset_source": "real_checkov",
            "finding_id": fid,
            "check_id": "CKV_AWS_20",
            "check_name": "S3 Public Read ACL",
            "check_description": "Detects public read ACLs",
            "resource_type": "aws_s3_bucket",
            "resource_id": f"aws_s3_bucket.bucket_{i + 1}",
            "file_path": f"/path/to/repo/main_{i + 1}.tf",
            "file_line_number": 10 + i,
            "original_scanner_severity": "HIGH",
            "repository_name": "sample-repo",
            "github_url": "https://github.com/org/sample-repo",
            "commit_hash": "abcdef1234567890",
            "checkov_version": "3.3.29",
        })
    return pd.DataFrame(rows)


def test_prepare_hybrid_dataset_joins_and_excludes_correctly(sample_synthetic_df, sample_real_df):
    """
    Tests that:
    1. Approved real findings are joined with approved reviewer labels.
    2. Unreviewed real findings are excluded.
    3. All synthetic findings are preserved.
    4. Model features do not leak provenance fields.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        syn_csv = tmp_path / "synthetic.csv"
        real_csv = tmp_path / "real.csv"
        rev_csv = tmp_path / "approved_reviewer_labels.csv"
        out_dir = tmp_path / "output"

        sample_synthetic_df.to_csv(syn_csv, index=False)
        sample_real_df.to_csv(real_csv, index=False)

        # Approve 2 out of 5 real findings (real_finding_1 and real_finding_2)
        approved_rows = [
            {
                "finding_id": "real_finding_1",
                "final_approved_label": "CRITICAL",
                "final_review_status": "APPROVED",
                "adjudicator_id": "expert_1",
                "adjudicator_rationale": "Direct internet exposure on production bucket",
            },
            {
                "finding_id": "real_finding_2",
                "final_approved_label": "HIGH",
                "final_review_status": "APPROVED",
                "adjudicator_id": "expert_2",
                "adjudicator_rationale": "Missing encryption on sensitive data store",
            },
            # real_finding_3 has unadjudicated disagreement -> should be EXCLUDED
            {
                "finding_id": "real_finding_3",
                "final_approved_label": "",
                "final_review_status": "EXCLUDED_DISAGREEMENT",
                "adjudicator_id": "",
                "adjudicator_rationale": "",
            },
        ]
        pd.DataFrame(approved_rows).to_csv(rev_csv, index=False)

        # Run hybrid dataset preparation
        df_hybrid, metadata, report = prepare_hybrid_dataset(
            synthetic_path=syn_csv,
            real_path=real_csv,
            reviewer_labels_path=rev_csv,
            output_dir=out_dir,
            mirror_to_backend=False,
        )

        # Verification 1: Record counts
        assert report["synthetic_record_count"] == 80
        assert report["real_record_count"] == 5
        assert report["approved_real_label_count"] == 2
        assert report["excluded_unlabelled_record_count"] == 3
        assert report["hybrid_dataset_total_count"] == 82
        assert len(df_hybrid) == 82

        # Verification 2: Data source distribution
        assert report["data_source_distribution"]["synthetic"] == 80
        assert report["data_source_distribution"]["real"] == 2

        # Verification 3: Joined real records
        real_records = df_hybrid[df_hybrid["data_source"] == "real"]
        assert len(real_records) == 2
        rf1 = real_records[real_records["finding_id"] == "real_finding_1"].iloc[0]
        rf2 = real_records[real_records["finding_id"] == "real_finding_2"].iloc[0]
        assert rf1["target_priority_tier"] == "CRITICAL"
        assert rf2["target_priority_tier"] == "HIGH"

        # Verification 4: Feature Anti-Leakage (No provenance or risk score in model features)
        forbidden_features = [
            "repository_name", "github_url", "commit_hash", "resource_id",
            "file_path", "file_line_number", "check_description", "target_risk_score",
            "adjudicator_id", "adjudicator_rationale",
        ]
        for col in forbidden_features:
            assert col not in df_hybrid.columns, f"Leaked column in model features: {col}"

        # Verification 5: Provenance Preserved in Metadata
        prov = metadata["real_findings_provenance"]
        assert "real_finding_1" in prov
        assert prov["real_finding_1"]["repository_name"] == "sample-repo"
        assert prov["real_finding_1"]["status"] == "APPROVED"
        assert prov["real_finding_1"]["approved_label"] == "CRITICAL"

        assert "real_finding_3" in prov
        assert prov["real_finding_3"]["status"] == "EXCLUDED_UNREVIEWED"

        # Verification 6: Compatibility with Model Training Validator
        # (Passes training pipeline dataset validation)
        validate_training_dataset(df_hybrid)


def test_prepare_hybrid_dataset_raises_on_null_values(sample_synthetic_df, sample_real_df):
    """Verifies that corrupted features with null values raise HybridDatasetError."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        syn_csv = tmp_path / "synthetic.csv"
        real_csv = tmp_path / "real.csv"

        # Corrupt synthetic with null
        bad_syn = sample_synthetic_df.copy()
        bad_syn.loc[0, "scanner_severity_num"] = None
        bad_syn.to_csv(syn_csv, index=False)
        sample_real_df.to_csv(real_csv, index=False)

        with pytest.raises(HybridDatasetError, match="Null values detected"):
            prepare_hybrid_dataset(
                synthetic_path=syn_csv,
                real_path=real_csv,
                output_dir=tmp_path / "out",
                mirror_to_backend=False,
            )


def test_prepare_hybrid_dataset_raises_on_invalid_labels(sample_synthetic_df, sample_real_df):
    """Verifies that invalid priority labels raise HybridDatasetError."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        syn_csv = tmp_path / "synthetic.csv"
        real_csv = tmp_path / "real.csv"

        # Corrupt synthetic with invalid label
        bad_syn = sample_synthetic_df.copy()
        bad_syn.loc[0, "target_priority_tier"] = "URGENT_CRITICAL"
        bad_syn.to_csv(syn_csv, index=False)
        sample_real_df.to_csv(real_csv, index=False)

        with pytest.raises(HybridDatasetError, match="Invalid label classes found"):
            prepare_hybrid_dataset(
                synthetic_path=syn_csv,
                real_path=real_csv,
                output_dir=tmp_path / "out",
                mirror_to_backend=False,
            )
