"""
Unit and integration tests for Model Inference and Evaluation Modules.

Tests:
- RiskPredictor output schema, bounds, and supporting factor extraction.
- Non-calibrated ranking score verification.
- Evaluation ranking metrics (P@K, R@K, NDCG@K).
- Robustness across edge-case feature vectors.
"""

from pathlib import Path
import pytest

from app.context_features import FindingFeatureVector
from app.evaluate_model import (
    calculate_dcg,
    calculate_ndcg_at_k,
    calculate_precision_and_recall_at_k,
    compute_rule_based_scores,
    run_comprehensive_evaluation,
)
from app.predict import RiskPrediction, RiskPredictor, predict_risk

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
MODELS_DIR = PROJECT_ROOT / "backend" / "models"


# ===========================================================================
# 1. Prediction Interface Tests
# ===========================================================================

def test_risk_predictor_single_prediction():
    predictor = RiskPredictor(models_dir=MODELS_DIR)

    # Insecure, production, sensitive bucket
    features = FindingFeatureVector(
        scanner_severity_num=3,  # HIGH
        scanner_severity_unspecified=0,
        resource_type_group="s3",
        finding_category="public_access",
        is_internet_exposed_evidence=1,
        is_encryption_missing_evidence=0,
        is_iam_wildcard_evidence=0,
        resource_finding_density=3,
        lines_of_code=25,
        env_tier=3,  # production
        data_sensitivity=2,  # confidential
        business_criticality=3,  # critical
        is_production=1,
        has_sensitive_data=1,
        compliance_scope=1,
        context_is_provided=1,
    )

    pred = predictor.predict(features)
    assert isinstance(pred, RiskPrediction)
    assert pred.predicted_tier in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    assert 0.0 <= pred.ranking_score <= 100.0
    assert pred.is_context_informed is True

    # Check softmax distribution
    probs = pred.tier_probabilities
    assert len(probs) == 4
    assert pytest.approx(sum(probs.values()), rel=1e-2) == 1.0

    # Disclaimer check (not a calibrated probability)
    assert "non-calibrated" in pred.disclaimer.lower()

    # Supporting factors check
    factors = [f.factor_name for f in pred.supporting_factors]
    assert "internet_exposure" in factors
    assert "environment_production" in factors
    assert "data_sensitivity" in factors


def test_risk_predictor_dampened_sandbox_sample():
    # High scanner severity, but sandbox environment with public data
    features = FindingFeatureVector(
        scanner_severity_num=4,  # CRITICAL
        scanner_severity_unspecified=0,
        resource_type_group="security_group",
        finding_category="network_exposure",
        is_internet_exposed_evidence=1,
        is_encryption_missing_evidence=0,
        is_iam_wildcard_evidence=0,
        resource_finding_density=1,
        lines_of_code=10,
        env_tier=0,  # sandbox
        data_sensitivity=0,  # public
        business_criticality=0,  # low
        is_production=0,
        has_sensitive_data=0,
        compliance_scope=0,
        context_is_provided=1,
    )

    pred = predict_risk(features, models_dir=MODELS_DIR)
    # The sandbox context should dampen the priority away from CRITICAL
    assert pred.predicted_tier in ["LOW", "MEDIUM", "HIGH"]
    factors = [f.factor_name for f in pred.supporting_factors]
    assert "environment_non_production" in factors
    assert "data_public" in factors


def test_risk_predictor_batch():
    predictor = RiskPredictor(models_dir=MODELS_DIR)
    f_dict1 = FindingFeatureVector(
        scanner_severity_num=1,
        scanner_severity_unspecified=0,
        resource_type_group="s3",
        finding_category="general_hygiene",
        is_internet_exposed_evidence=0,
        is_encryption_missing_evidence=0,
        is_iam_wildcard_evidence=0,
        resource_finding_density=1,
        lines_of_code=8,
        env_tier=1,
        data_sensitivity=1,
        business_criticality=1,
        is_production=0,
        has_sensitive_data=0,
        compliance_scope=0,
        context_is_provided=1,
    )
    results = predictor.predict_batch([f_dict1, f_dict1])
    assert len(results) == 2
    assert results[0].predicted_tier == results[1].predicted_tier
    assert results[0].ranking_score == results[1].ranking_score


# ===========================================================================
# 2. Evaluation Metric Unit Tests
# ===========================================================================

def test_ndcg_and_precision_calculation():
    # Ideal order: grades [3, 2, 1, 0], scores [100, 75, 50, 25]
    relevances = [3, 2, 1, 0]
    scores = [100.0, 75.0, 50.0, 25.0]

    # Perfect ranking should yield NDCG = 1.0
    ndcg_top2 = calculate_ndcg_at_k(relevances, scores, k=2)
    assert ndcg_top2 == 1.0

    # Inverted ranking should yield lower NDCG
    bad_scores = [10.0, 20.0, 30.0, 40.0]
    ndcg_bad = calculate_ndcg_at_k(relevances, bad_scores, k=2)
    assert ndcg_bad < 1.0

    # Precision & Recall
    is_relevant = [True, True, False, False]
    p_2, r_2 = calculate_precision_and_recall_at_k(is_relevant, scores, k=2)
    assert p_2 == 1.0
    assert r_2 == 1.0


def test_comprehensive_evaluation_execution():
    results = run_comprehensive_evaluation(models_dir=MODELS_DIR)
    assert "classification_metrics" in results
    assert "ranking_evaluation" in results
    assert "dataset_limitations" in results

    # Full context model must outperform SAST-only baseline on contextual test set
    f1_context = results["classification_metrics"]["proposed_xgboost_with_context"]["macro_f1"]
    f1_sast = results["classification_metrics"]["sast_only_xgboost_baseline"]["macro_f1"]
    assert f1_context > f1_sast

    # Ranking evaluation contains all 4 systems
    systems = results["ranking_evaluation"]
    assert "checkov_base_severity" in systems
    assert "documented_rule_based" in systems
    assert "xgboost_sast_only" in systems
    assert "xgboost_with_context" in systems
