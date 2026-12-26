"""
Model Training Pipeline for IaC Security Risk Prioritization.

Trains an XGBoost multiclass classifier to prioritize security misconfigurations into:
LOW, MEDIUM, HIGH, and CRITICAL risk tiers.

Guarantees:
- Validates dataset and labels before training.
- Group-based splitting (StratifiedGroupKFold / GroupShuffleSplit) by scenario to prevent leakage.
- Fits preprocessors exclusively on training data.
- Evaluates hyperparameter cross-validation within training splits.
- Trains both full context model and SAST-only baseline for comparative benchmarking.
- Serializes model, preprocessing pipeline, and versioned metadata to backend/models/.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.metrics import classification_report, f1_score
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold
from sklearn.preprocessing import OneHotEncoder, StandardScaler
import xgboost as xgb

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"

LABEL_MAPPING: dict[str, int] = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}
INV_LABEL_MAPPING: dict[int, str] = {v: k for k, v in LABEL_MAPPING.items()}

CATEGORICAL_FEATURES = ["resource_type_group", "finding_category"]
NUMERICAL_FEATURES_CONTEXT = [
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
ALL_CONTEXT_FEATURES = CATEGORICAL_FEATURES + NUMERICAL_FEATURES_CONTEXT

# Feature subset for SAST-only model (no organizational/business context)
SAST_ONLY_FEATURES = [
    "resource_type_group",
    "finding_category",
    "scanner_severity_num",
    "scanner_severity_unspecified",
    "is_internet_exposed_evidence",
    "is_encryption_missing_evidence",
    "is_iam_wildcard_evidence",
    "resource_finding_density",
    "lines_of_code",
]


class DatasetValidationError(Exception):
    """Raised when training dataset fails integrity or schema checks."""
    pass


def validate_training_dataset(df: pd.DataFrame) -> None:
    """
    Validates dataset completeness, required columns, and label validity.
    """
    if df.empty:
        raise DatasetValidationError("Dataset is empty.")

    required_cols = ALL_CONTEXT_FEATURES + ["target_priority_tier", "scenario_group"]
    missing_cols = [c for c in required_cols if c not in df.columns]
    if missing_cols:
        raise DatasetValidationError(f"Dataset missing required columns: {missing_cols}")

    # Check for NaN / null values
    null_counts = df[required_cols].isnull().sum()
    if null_counts.any():
        bad_cols = null_counts[null_counts > 0].to_dict()
        raise DatasetValidationError(f"Dataset contains null values: {bad_cols}")

    # Validate label classes
    valid_labels = set(LABEL_MAPPING.keys())
    observed_labels = set(df["target_priority_tier"].unique())
    invalid_labels = observed_labels - valid_labels
    if invalid_labels:
        raise DatasetValidationError(f"Invalid label classes detected: {invalid_labels}")

    # Ensure minimum sample representation per class
    counts = df["target_priority_tier"].value_counts().to_dict()
    for tier, count in counts.items():
        if count < 20:
            raise DatasetValidationError(f"Class '{tier}' has insufficient samples ({count} < 20).")


def build_preprocessor(feature_columns: list[str]) -> ColumnTransformer:
    """Creates a ColumnTransformer fitted on designated categorical and numeric columns."""
    cat_cols = [c for c in feature_columns if c in CATEGORICAL_FEATURES]
    num_cols = [c for c in feature_columns if c not in CATEGORICAL_FEATURES]

    transformers = []
    if cat_cols:
        transformers.append(
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                cat_cols,
            )
        )
    if num_cols:
        transformers.append(
            (
                "num",
                StandardScaler(),
                num_cols,
            )
        )

    return ColumnTransformer(transformers=transformers, remainder="drop")


def train_and_save_pipeline(
    dataset_csv_path: Optional[Union[str, Path]] = None,
    models_dir: Optional[Union[str, Path]] = None,
    random_seed: int = 42,
) -> dict[str, Any]:
    """
    Executes end-to-end model training, cross-validation, and artifact serialization.
    """
    data_path = Path(dataset_csv_path) if dataset_csv_path else DATA_DIR / "synthetic_training_dataset.csv"
    out_dir = Path(models_dir) if models_dir else MODELS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    if not data_path.exists():
        raise FileNotFoundError(f"Training dataset not found at {data_path}. Run app.dataset first.")

    df = pd.read_csv(data_path)
    validate_training_dataset(df)

    y = df["target_priority_tier"].map(LABEL_MAPPING).values
    groups = df["scenario_group"].values

    # Step 1: Scenario-Level Group Split (80% Train, 20% Held-Out Test)
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=random_seed)
    train_idx, test_idx = next(sgkf.split(df, y, groups=groups))

    df_train = df.iloc[train_idx].copy()
    df_test = df.iloc[test_idx].copy()
    y_train = y[train_idx]
    y_test = y[test_idx]

    logger.info(f"Split dataset: Train={len(df_train)} samples, Test={len(df_test)} samples.")

    # -----------------------------------------------------------------------
    # Step 2: Fit Preprocessor ONLY on Training Data (Zero Target Leakage)
    # -----------------------------------------------------------------------
    preprocessor = build_preprocessor(ALL_CONTEXT_FEATURES)
    X_train_raw = df_train[ALL_CONTEXT_FEATURES]
    X_test_raw = df_test[ALL_CONTEXT_FEATURES]

    X_train = preprocessor.fit_transform(X_train_raw)
    X_test = preprocessor.transform(X_test_raw)

    # Feature names after one-hot encoding
    feature_names = preprocessor.get_feature_names_out().tolist()

    # -----------------------------------------------------------------------
    # Step 3: Hyperparameter Tuning within Training Split
    # -----------------------------------------------------------------------
    base_xgb = xgb.XGBClassifier(
        objective="multi:softprob",
        num_class=4,
        eval_metric="mlogloss",
        random_state=random_seed,
        n_jobs=-1,
    )

    param_grid = {
        "max_depth": [3, 4, 5],
        "learning_rate": [0.05, 0.1],
        "n_estimators": [60, 100],
        "subsample": [0.8, 1.0],
    }

    # Cross-validation inside training set only
    cv_splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=random_seed)
    train_groups = df_train["scenario_group"].values

    grid_search = GridSearchCV(
        estimator=base_xgb,
        param_grid=param_grid,
        cv=list(cv_splitter.split(X_train, y_train, groups=train_groups)),
        scoring="f1_macro",
        n_jobs=-1,
        verbose=0,
    )

    start_train = time.perf_counter()
    grid_search.fit(X_train, y_train)
    training_duration = time.perf_counter() - start_train

    best_model = grid_search.best_estimator_
    best_params = grid_search.best_params_
    best_cv_f1 = float(grid_search.best_score_)

    # -----------------------------------------------------------------------
    # Step 4: Evaluate on Held-Out Test Set
    # -----------------------------------------------------------------------
    y_pred = best_model.predict(X_test)
    test_f1_macro = float(f1_score(y_test, y_pred, average="macro"))
    report = classification_report(
        y_test,
        y_pred,
        target_names=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        output_dict=True,
    )

    # Feature Importance (Gain)
    importance_scores = best_model.feature_importances_.tolist()
    feature_importance = [
        {"feature": name, "importance": round(float(imp), 4)}
        for name, imp in sorted(zip(feature_names, importance_scores), key=lambda x: x[1], reverse=True)
    ]

    # -----------------------------------------------------------------------
    # Step 5: Train Baseline SAST-Only Model (No Context)
    # -----------------------------------------------------------------------
    sast_preprocessor = build_preprocessor(SAST_ONLY_FEATURES)
    X_train_sast = sast_preprocessor.fit_transform(df_train[SAST_ONLY_FEATURES])
    X_test_sast = sast_preprocessor.transform(df_test[SAST_ONLY_FEATURES])

    sast_model = xgb.XGBClassifier(
        objective="multi:softprob",
        num_class=4,
        max_depth=best_params.get("max_depth", 4),
        learning_rate=best_params.get("learning_rate", 0.1),
        n_estimators=best_params.get("n_estimators", 80),
        random_state=random_seed,
        n_jobs=-1,
    )
    sast_model.fit(X_train_sast, y_train)

    # -----------------------------------------------------------------------
    # Step 6: Serialize Artifacts
    # -----------------------------------------------------------------------
    model_file = out_dir / "xgb_risk_classifier.joblib"
    prep_file = out_dir / "preprocessor.joblib"
    sast_model_file = out_dir / "xgb_sast_only.joblib"
    sast_prep_file = out_dir / "preprocessor_sast_only.joblib"
    metadata_file = out_dir / "model_metadata.json"
    label_map_file = out_dir / "label_mapping.json"
    test_split_file = out_dir / "test_split_indices.json"

    joblib.dump(best_model, model_file)
    joblib.dump(preprocessor, prep_file)
    joblib.dump(sast_model, sast_model_file)
    joblib.dump(sast_preprocessor, sast_prep_file)

    with open(label_map_file, "w", encoding="utf-8") as f:
        json.dump(
            {"label_to_int": LABEL_MAPPING, "int_to_label": INV_LABEL_MAPPING},
            f,
            indent=2,
        )

    # Save test split indices so evaluation can use the exact identical held-out set
    with open(test_split_file, "w", encoding="utf-8") as f:
        json.dump(
            {
                "train_indices": train_idx.tolist(),
                "test_indices": test_idx.tolist(),
                "test_sample_count": len(test_idx),
            },
            f,
            indent=2,
        )

    metadata: dict[str, Any] = {
        "model_version": "1.0.0",
        "algorithm": "XGBClassifier",
        "trained_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "random_seed": random_seed,
        "sample_counts": {"total": len(df), "train": len(df_train), "test": len(df_test)},
        "best_hyperparameters": best_params,
        "train_cv_f1_macro": round(best_cv_f1, 4),
        "test_f1_macro": round(test_f1_macro, 4),
        "training_duration_seconds": round(training_duration, 2),
        "classification_report": report,
        "top_feature_importance": feature_importance[:8],
        "all_feature_importance": feature_importance,
    }

    with open(metadata_file, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    logger.info(f"Model and artifacts successfully serialized to {out_dir}")
    return metadata


if __name__ == "__main__":
    meta = train_and_save_pipeline()
    print("Training Complete!")
    print(f"Model Version: {meta['model_version']}")
    print(f"Test Macro F1: {meta['test_f1_macro']}")
    print(f"Best Hyperparameters: {meta['best_hyperparameters']}")
    print("\nTop 5 Important Features:")
    for item in meta["top_feature_importance"][:5]:
        print(f"  - {item['feature']}: {item['importance']}")
