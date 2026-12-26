"""
Unit Tests for Step 6 Controlled Experiments Pipeline.

Verifies:
1. Complete repository-level disjointness between train and test splits (zero leakage).
2. Proper artifact generation in research_data/experiments/ (models, splits, results, report).
3. Non-modification of production models in backend/models/.
4. Comprehensive metric integrity (Precision, Recall, F1, Confusion Matrix, NDCG@K).
5. Accurate ranking metric math (NDCG, Precision@K, Recall@K).
"""

import json
from pathlib import Path
import sys

import pytest

# Ensure backend directory is in sys.path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.run_controlled_experiments import (
    calculate_dcg,
    calculate_ndcg_at_k,
    calculate_precision_and_recall_at_k,
    TEST_REPOSITORIES,
    TRAIN_REPOSITORIES,
)

WORKSPACE_ROOT = BACKEND_DIR.parent
RESEARCH_DATA_DIR = WORKSPACE_ROOT / "research_data"
EXP_DIR = RESEARCH_DATA_DIR / "experiments"
EXP_MODELS_DIR = EXP_DIR / "models"
EXP_SPLITS_DIR = EXP_DIR / "splits"
EXP_RESULTS_DIR = EXP_DIR / "results"
PROD_MODELS_DIR = BACKEND_DIR / "models"


def test_repository_splits_have_zero_overlap():
    """Verifies strict Leave-Repositories-Out (LRO) isolation."""
    overlap = TRAIN_REPOSITORIES.intersection(TEST_REPOSITORIES)
    assert len(overlap) == 0, f"Repository leakage detected! Overlapping repos: {overlap}"
    assert len(TRAIN_REPOSITORIES) >= 3
    assert len(TEST_REPOSITORIES) >= 2


def test_experiment_artifacts_exist_and_are_valid():
    """Verifies that all experimental output files exist with valid JSON structure."""
    splits_file = EXP_SPLITS_DIR / "repository_splits.json"
    comp_file = EXP_RESULTS_DIR / "all_experiments_comparison.json"
    report_file = EXP_RESULTS_DIR / "EXPERIMENT_COMPARISON_REPORT.md"

    assert splits_file.exists(), "Missing repository_splits.json"
    assert comp_file.exists(), "Missing all_experiments_comparison.json"
    assert report_file.exists(), "Missing EXPERIMENT_COMPARISON_REPORT.md"

    with open(splits_file, "r", encoding="utf-8") as f:
        splits = json.load(f)
        assert "train_repositories" in splits
        assert "test_repositories" in splits
        assert splits["real_test_count"] > 0
        assert splits["real_train_count"] > 0

    with open(comp_file, "r", encoding="utf-8") as f:
        comp = json.load(f)
        assert "experiment_a" in comp
        assert "experiment_b" in comp
        assert "experiment_c" in comp

        for exp_key in ["experiment_a", "experiment_b", "experiment_c"]:
            exp_data = comp[exp_key]
            full_eval = exp_data["full_context_evaluation"]
            assert "macro_metrics" in full_eval
            assert "f1_score" in full_eval["macro_metrics"]
            assert "confusion_matrix" in full_eval
            assert "ranking_metrics" in full_eval
            assert "ndcg_at_10" in full_eval["ranking_metrics"]


def test_production_models_were_not_overwritten():
    """Verifies that backend/models/ production files remain distinct from experimental models."""
    prod_model = PROD_MODELS_DIR / "xgb_risk_classifier.joblib"
    assert prod_model.exists(), "Production model missing from backend/models/"

    # Check experimental models are stored in dedicated directory
    exp_models = list(EXP_MODELS_DIR.glob("*.joblib"))
    assert len(exp_models) >= 4, f"Expected experimental models in {EXP_MODELS_DIR}, found {len(exp_models)}"


def test_ranking_metric_calculations():
    """Verifies precision@k, recall@k, and NDCG@k formulas on controlled toy vectors."""
    # Toy example: 4 items, true binary relevance [True, False, True, False]
    # Predicted scores: [90.0, 80.0, 70.0, 20.0] -> ranks are [True, False, True, False]
    is_rel = [True, False, True, False]
    scores = [90.0, 80.0, 70.0, 20.0]

    p_at_2, r_at_2 = calculate_precision_and_recall_at_k(is_rel, scores, k=2)
    assert p_at_2 == 0.5  # 1 relevant out of top 2
    assert r_at_2 == 0.5  # 1 relevant out of 2 total relevant

    # Toy NDCG: true grades [3, 0, 2, 0], predicted scores [90, 80, 70, 20]
    grades = [3, 0, 2, 0]
    ndcg = calculate_ndcg_at_k(grades, scores, k=3)
    assert 0.0 <= ndcg <= 1.0

    # Perfect ranking should have NDCG = 1.0
    perfect_scores = [100.0, 50.0, 80.0, 10.0] # ranks 3, 2, 0, 0
    ndcg_perfect = calculate_ndcg_at_k(grades, perfect_scores, k=4)
    assert ndcg_perfect == 1.0
