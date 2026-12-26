"""
Risk Prediction and Prioritization Inference Service.

Loads the trained XGBoost classification model and preprocessor to infer
risk categories, relative priority ranking scores, and feature attributions.

Notice:
Ranking scores are relative priority indexes for queue ordering, NOT calibrated
statistical probabilities.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import joblib
import numpy as np
import pandas as pd
from pydantic import BaseModel, ConfigDict, Field

from app.context_features import FindingFeatureVector

logger = logging.getLogger(__name__)

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"

# Tier weights for relative queue ranking index calculation (0 to 100 scale)
# Weighted expectation across softprob distribution
TIER_SCORE_WEIGHTS: dict[str, float] = {
    "LOW": 15.0,
    "MEDIUM": 45.0,
    "HIGH": 72.0,
    "CRITICAL": 95.0,
}


class SupportingFactor(BaseModel):
    """An individual feature or observation contributing to the risk assessment."""
    factor_name: str
    impact_level: str  # ELEVATING, NEUTRAL, DAMPENING
    description: str


class RiskPrediction(BaseModel):
    """Normalized response payload for a single misconfiguration risk assessment."""
    model_config = ConfigDict(extra="ignore")

    predicted_tier: str = Field(description="Predicted risk priority category: LOW, MEDIUM, HIGH, CRITICAL")
    ranking_score: float = Field(description="Uncalibrated relative priority index [0.0 - 100.0] for triage queue sorting")
    tier_probabilities: dict[str, float] = Field(description="Raw model softmax probability distribution across classes")
    supporting_factors: list[SupportingFactor] = Field(default_factory=list, description="Top evidence factors and context drivers")
    is_context_informed: bool = Field(description="True if explicit resource context was available, False if fallback defaults were used")
    disclaimer: str = Field(
        default="Ranking score is a non-calibrated relative prioritization index for sorting triage queues, not an empirical statistical probability.",
        description="Scientific interpretation disclaimer",
    )


class RiskPredictor:
    """Singleton-ready inference engine for IaC risk prioritization."""

    def __init__(self, models_dir: Optional[Union[str, Path]] = None):
        self.models_dir = Path(models_dir) if models_dir else MODELS_DIR
        self.model = None
        self.preprocessor = None
        self.label_mapping = {}
        self.inv_label_mapping = {}
        self.feature_importance_map = {}
        self._load_artifacts()

    def _load_artifacts(self) -> None:
        """Loads serialized XGBoost model, preprocessor, and metadata."""
        model_path = self.models_dir / "xgb_risk_classifier.joblib"
        prep_path = self.models_dir / "preprocessor.joblib"
        label_path = self.models_dir / "label_mapping.json"
        meta_path = self.models_dir / "model_metadata.json"

        if not model_path.exists() or not prep_path.exists():
            raise FileNotFoundError(
                f"Model artifacts not found in '{self.models_dir}'. Run train_model.py first."
            )

        self.model = joblib.load(model_path)
        self.preprocessor = joblib.load(prep_path)

        if label_path.exists():
            with open(label_path, "r", encoding="utf-8") as f:
                mappings = json.load(f)
                self.inv_label_mapping = {int(k): v for k, v in mappings.get("int_to_label", {}).items()}
                self.label_mapping = mappings.get("label_to_int", {})
        else:
            self.inv_label_mapping = {0: "LOW", 1: "MEDIUM", 2: "HIGH", 3: "CRITICAL"}

        if meta_path.exists():
            with open(meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
                for item in meta.get("all_feature_importance", []):
                    self.feature_importance_map[item["feature"]] = item["importance"]

    def _extract_supporting_factors(self, f_dict: dict[str, Any]) -> list[SupportingFactor]:
        """Identifies key contributing technical and contextual factors."""
        factors: list[SupportingFactor] = []

        # 1. Internet Exposure
        if f_dict.get("is_internet_exposed_evidence") == 1:
            factors.append(
                SupportingFactor(
                    factor_name="internet_exposure",
                    impact_level="ELEVATING",
                    description="Configuration allows direct internet exposure (0.0.0.0/0, public ACL, or public endpoint).",
                )
            )

        # 2. Environmental Tier
        env = f_dict.get("env_tier", -1)
        if env == 3:
            factors.append(
                SupportingFactor(
                    factor_name="environment_production",
                    impact_level="ELEVATING",
                    description="Resource is deployed in an active Production environment.",
                )
            )
        elif env in [0, 1]:
            factors.append(
                SupportingFactor(
                    factor_name="environment_non_production",
                    impact_level="DAMPENING",
                    description="Resource is in a development or sandbox environment with reduced operational blast radius.",
                )
            )

        # 3. Data Sensitivity
        sens = f_dict.get("data_sensitivity", -1)
        if sens in [2, 3]:
            label = "Restricted" if sens == 3 else "Confidential"
            factors.append(
                SupportingFactor(
                    factor_name="data_sensitivity",
                    impact_level="ELEVATING",
                    description=f"Resource is classified as storing {label} data.",
                )
            )
        elif sens == 0:
            factors.append(
                SupportingFactor(
                    factor_name="data_public",
                    impact_level="DAMPENING",
                    description="Resource stores publicly accessible data.",
                )
            )

        # 4. IAM Wildcards
        if f_dict.get("is_iam_wildcard_evidence") == 1:
            factors.append(
                SupportingFactor(
                    factor_name="iam_wildcard_permissions",
                    impact_level="ELEVATING",
                    description="Overly permissive administrative wildcard permissions detected.",
                )
            )

        # 5. Encryption
        if f_dict.get("is_encryption_missing_evidence") == 1:
            factors.append(
                SupportingFactor(
                    factor_name="encryption_missing",
                    impact_level="ELEVATING",
                    description="Missing or disabled encryption at rest.",
                )
            )

        # 6. Compound Finding Density
        density = f_dict.get("resource_finding_density", 1)
        if density > 1:
            factors.append(
                SupportingFactor(
                    factor_name="compound_vulnerability_density",
                    impact_level="ELEVATING",
                    description=f"Resource has {density} co-located security findings compounding risk.",
                )
            )

        # 7. Regulatory Compliance
        if f_dict.get("compliance_scope") == 1:
            factors.append(
                SupportingFactor(
                    factor_name="compliance_governance",
                    impact_level="ELEVATING",
                    description="Resource is subject to formal regulatory compliance governance.",
                )
            )

        # 8. Unspecified / Fallback Context Notice
        if f_dict.get("context_is_provided") == 0:
            factors.append(
                SupportingFactor(
                    factor_name="default_fallback_context",
                    impact_level="NEUTRAL",
                    description="No explicit organizational metadata supplied; baseline defaults used.",
                )
            )

        return factors

    def predict(self, feature_vector: Union[FindingFeatureVector, dict[str, Any]]) -> RiskPrediction:
        """
        Infers risk category and relative queue priority score for a single feature vector.
        """
        if isinstance(feature_vector, FindingFeatureVector):
            f_dict = feature_vector.to_dict()
        else:
            f_dict = dict(feature_vector)

        # Prepare single-row DataFrame
        df_row = pd.DataFrame([f_dict])
        X_trans = self.preprocessor.transform(df_row)

        # Softmax probabilities across classes: [LOW, MEDIUM, HIGH, CRITICAL]
        raw_probs = self.model.predict_proba(X_trans)[0]

        tier_probs: dict[str, float] = {}
        for idx, prob in enumerate(raw_probs):
            class_name = self.inv_label_mapping.get(idx, f"CLASS_{idx}")
            tier_probs[class_name] = round(float(prob), 4)

        # Discrete predicted tier (argmax)
        best_class_idx = int(np.argmax(raw_probs))
        predicted_tier = self.inv_label_mapping.get(best_class_idx, "UNKNOWN")

        # Compute relative ranking index (weighted expected value across class distribution)
        ranking_score = 0.0
        for tier, prob in tier_probs.items():
            ranking_score += prob * TIER_SCORE_WEIGHTS.get(tier, 50.0)

        ranking_score = round(float(np.clip(ranking_score, 0.0, 100.0)), 2)

        supporting_factors = self._extract_supporting_factors(f_dict)
        is_context_provided = bool(f_dict.get("context_is_provided", 0))

        return RiskPrediction(
            predicted_tier=predicted_tier,
            ranking_score=ranking_score,
            tier_probabilities=tier_probs,
            supporting_factors=supporting_factors,
            is_context_informed=is_context_provided,
        )

    def predict_batch(
        self, feature_vectors: list[Union[FindingFeatureVector, dict[str, Any]]]
    ) -> list[RiskPrediction]:
        """Batch inference for multiple misconfiguration feature vectors."""
        return [self.predict(fv) for fv in feature_vectors]


# Module-level convenience function
_PREDICTOR_INSTANCE: Optional[RiskPredictor] = None


def is_model_available(models_dir: Optional[Union[str, Path]] = None) -> bool:
    """Checks whether the trained XGBoost model and preprocessor artifacts exist."""
    mdir = Path(models_dir) if models_dir else MODELS_DIR
    model_file = mdir / "xgb_risk_classifier.joblib"
    prep_file = mdir / "preprocessor.joblib"
    meta_file = mdir / "model_metadata.json"
    return model_file.exists() and prep_file.exists() and meta_file.exists()


def predict_risk(
    feature_vector: Union[FindingFeatureVector, dict[str, Any]],
    models_dir: Optional[Union[str, Path]] = None,
) -> RiskPrediction:
    """Infers risk priority for a single feature vector."""
    global _PREDICTOR_INSTANCE
    if _PREDICTOR_INSTANCE is None or models_dir is not None:
        _PREDICTOR_INSTANCE = RiskPredictor(models_dir=models_dir)
    return _PREDICTOR_INSTANCE.predict(feature_vector)
