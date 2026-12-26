"""
Tests for Synthetic Training Dataset Generator (backend/app/dataset.py).

Verifies:
- Reproducibility with identical random seeds.
- Target leakage prevention (features strictly match FindingFeatureVector).
- Clear documentation of synthetic markers and labels.
- Presence of contextual elevations and demotions.
- Label range bounds and absence of missing/null values.
"""

from pathlib import Path

import pandas as pd
import pytest

from app.context_features import FindingFeatureVector
from app.dataset import generate_synthetic_dataset

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = PROJECT_ROOT / "backend" / "data"


def test_dataset_reproducibility():
    df1, meta1 = generate_synthetic_dataset(num_samples=200, seed=123)
    df2, meta2 = generate_synthetic_dataset(num_samples=200, seed=123)
    df_diff, _ = generate_synthetic_dataset(num_samples=200, seed=999)

    # Identical seed produces identical dataset
    pd.testing.assert_frame_equal(df1, df2)

    # Different seed produces different risk distribution
    assert not df1["target_risk_score"].equals(df_diff["target_risk_score"])


def test_dataset_clearly_marked_synthetic():
    df, meta = generate_synthetic_dataset(num_samples=100, seed=42)

    assert meta.get("is_synthetic") is True
    assert "synthetic_sample_type" in df.columns
    assert set(df["synthetic_sample_type"].unique()) == {
        "standard_synthetic",
        "contextually_elevated",
        "contextually_demoted",
    }


def test_zero_target_leakage():
    df, _ = generate_synthetic_dataset(num_samples=100, seed=42)

    target_columns = {"target_risk_score", "target_priority_tier", "synthetic_sample_type", "scenario_group"}
    feature_columns = [col for col in df.columns if col not in target_columns]

    # Every feature column in the dataset must strictly match FindingFeatureVector
    expected_fields = list(FindingFeatureVector.model_fields.keys())
    assert sorted(feature_columns) == sorted(expected_fields)


def test_contextual_priority_divergence():
    df, _ = generate_synthetic_dataset(num_samples=500, seed=42)

    # 1. Elevated cases: Scanner severity is LOW (1) or UNSPECIFIED (0), but assigned priority is HIGH or CRITICAL
    elevated = df[df["synthetic_sample_type"] == "contextually_elevated"]
    assert len(elevated) > 0
    assert (elevated["scanner_severity_num"] <= 1).all()
    # Contextual priority must be elevated
    assert (elevated["target_priority_tier"].isin(["HIGH", "CRITICAL"])).all()
    assert (elevated["target_risk_score"] >= 55.0).all()

    # 2. Demoted cases: Scanner severity is HIGH (3) or CRITICAL (4), but assigned priority is LOW or MEDIUM
    demoted = df[df["synthetic_sample_type"] == "contextually_demoted"]
    assert len(demoted) > 0
    assert (demoted["scanner_severity_num"] >= 3).all()
    # Contextual priority must be dampened by sandbox/public test environment
    assert (demoted["target_priority_tier"].isin(["LOW", "MEDIUM"])).all()
    assert (demoted["target_risk_score"] < 55.0).all()


def test_dataset_no_nulls_and_score_bounds():
    df, meta = generate_synthetic_dataset(num_samples=300, seed=42)

    # No null values
    assert df.isnull().sum().sum() == 0

    # Scores strictly bounded in [0.0, 100.0]
    assert (df["target_risk_score"] >= 0.0).all()
    assert (df["target_risk_score"] <= 100.0).all()

    # Valid discrete tiers
    assert set(df["target_priority_tier"].unique()).issubset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
