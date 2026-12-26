"""
End-to-End Workflow Integration Test.

Formally tests and validates the entire 10-step pipeline required for
"AI-Based Risk Prioritization of Terraform Security Misconfigurations Using Checkov":

1. Select a Terraform sample.
2. Run Checkov against the actual file.
3. Parse its JSON output.
4. Enrich findings with available context.
5. Load a compatible XGBoost model.
6. Generate predictions.
7. Store the scan and findings in SQLite.
8. Validate API responses for React dashboard rendering.
9. Verify individual findings and their code/context evidence.
10. Verify actual empirical model evaluation results.
"""

import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings
from app.scanner import (
    validate_target_path,
    scan_terraform,
    is_checkov_available,
    NormalizedFinding,
)
from app.context_features import ContextStore, FeatureExtractor, FindingFeatureVector
from app.predict import RiskPredictor, is_model_available

client = TestClient(app)


def test_e2e_10_step_workflow():
    """
    Executes the comprehensive 10-step end-to-end integration workflow.
    """
    # -------------------------------------------------------------------------
    # Step 1: Select a Terraform sample
    # -------------------------------------------------------------------------
    sample_rel_path = "terraform_samples/insecure/s3_public_access.tf"
    project_root = settings.BASE_DIR.parent
    sample_file = project_root / sample_rel_path

    assert sample_file.exists(), f"Sample file not found at {sample_file}"
    assert sample_file.stat().st_size > 0, "Sample file is empty"
    content = sample_file.read_text(encoding="utf-8")
    assert "aws_s3_bucket" in content, "Sample does not contain expected aws_s3_bucket resource"
    assert "AKIA" not in content and "SECRET" not in content, "Real credentials detected in sample file"

    validated_path = validate_target_path(sample_rel_path, allowed_base_dir=project_root)
    assert validated_path.exists(), "Target path validation failed to resolve path"

    # -------------------------------------------------------------------------
    # Step 2: Run Checkov against the actual file
    # -------------------------------------------------------------------------
    if not is_checkov_available():
        pytest.skip("Checkov engine not available in environment; skipping live Checkov scan steps.")

    scan_result = scan_terraform(
        target_path=validated_path,
        allowed_base_dir=project_root,
        timeout_seconds=settings.SCAN_TIMEOUT_SECONDS,
    )
    assert scan_result.success is True, f"Scan execution failed: {scan_result.error_message}"

    # -------------------------------------------------------------------------
    # Step 3: Parse its JSON output
    # -------------------------------------------------------------------------
    assert len(scan_result.findings) > 0, "Expected at least 1 finding from insecure S3 sample"
    first_finding = scan_result.findings[0]
    assert isinstance(first_finding, NormalizedFinding)
    assert first_finding.check_id.startswith("CKV"), f"Unexpected check ID format: {first_finding.check_id}"
    assert first_finding.resource_id, "Missing resource identifier"
    assert first_finding.file_path, "Missing file path"
    assert first_finding.severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "UNSPECIFIED")
    assert isinstance(first_finding.line_range, list), "Line range must be a list"

    # -------------------------------------------------------------------------
    # Step 4: Enrich findings with available context
    # -------------------------------------------------------------------------
    context_store = ContextStore.from_file(settings.DEFAULT_CONTEXT_FILE)
    ctx, matched = context_store.get_context(first_finding.resource_id)
    assert ctx is not None, "Context retrieval returned None"
    assert ctx.environment in ("production", "staging", "development", "sandbox", "unknown")

    extractor = FeatureExtractor()
    feature_vector = extractor.extract_single(
        finding=first_finding,
        context=ctx,
        is_context_provided=matched,
        resource_density=len(scan_result.findings),
    )
    assert isinstance(feature_vector, FindingFeatureVector)
    vec_dict = feature_vector.to_dict()
    # Confirm zero target leakage (no label fields)
    assert "target_risk_tier" not in vec_dict
    assert "target_ranking_score" not in vec_dict
    assert "risk_tier" not in vec_dict

    # -------------------------------------------------------------------------
    # Step 5: Load a compatible XGBoost model
    # -------------------------------------------------------------------------
    assert is_model_available(settings.MODELS_DIR) is True, "Trained model artifacts missing in models/"
    predictor = RiskPredictor(models_dir=settings.MODELS_DIR)
    assert predictor.model is not None, "XGBoost model failed to load"
    assert predictor.preprocessor is not None, "Preprocessor failed to load"
    assert len(predictor.inv_label_mapping) == 4, "Expected 4 risk tier classes"

    # -------------------------------------------------------------------------
    # Step 6: Generate predictions
    # -------------------------------------------------------------------------
    prediction = predictor.predict(feature_vector)
    assert prediction.predicted_tier in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert 0.0 <= prediction.ranking_score <= 100.0, f"Score out of bounds: {prediction.ranking_score}"
    assert len(prediction.tier_probabilities) == 4, "Probabilities must cover all 4 tiers"
    prob_sum = sum(prediction.tier_probabilities.values())
    assert 0.99 <= prob_sum <= 1.01, f"Probabilities do not sum to 1.0: {prob_sum}"
    assert len(prediction.supporting_factors) > 0, "Expected supporting explainability factors"

    # -------------------------------------------------------------------------
    # Step 7: Store the scan and findings (via API endpoint)
    # -------------------------------------------------------------------------
    trigger_resp = client.post(
        "/api/v1/scan",
        json={"target_path": sample_rel_path},
    )
    assert trigger_resp.status_code == 200, f"Trigger scan failed: {trigger_resp.text}"
    scan_data = trigger_resp.json()
    scan_id = scan_data["scan_id"]
    assert scan_id, "Missing scan_id in response"
    assert scan_data["status"] == "COMPLETED"
    assert len(scan_data["findings"]) > 0

    # -------------------------------------------------------------------------
    # Step 8: Retrieve and validate results schema for React frontend
    # -------------------------------------------------------------------------
    get_resp = client.get(f"/api/v1/findings/{scan_id}")
    assert get_resp.status_code == 200
    detail = get_resp.json()
    assert detail["scan_id"] == scan_id
    assert "summary" in detail
    assert detail["summary"]["failed"] == len(detail["findings"])

    # Also test /scans/{scan_id}
    scan_alias_resp = client.get(f"/api/v1/scans/{scan_id}")
    assert scan_alias_resp.status_code == 200

    # Verify scan appears in /scans history
    history_resp = client.get("/api/v1/scans")
    assert history_resp.status_code == 200
    history = history_resp.json()
    assert any(s["scan_id"] == scan_id for s in history), "Scan missing from history list"

    # -------------------------------------------------------------------------
    # Step 9: Open individual findings and view their evidence
    # -------------------------------------------------------------------------
    sample_finding = detail["findings"][0]
    # 1. Real Checkov Finding Evidence
    assert "real_checkov_finding" in sample_finding
    real = sample_finding["real_checkov_finding"]
    assert real["check_id"].startswith("CKV")
    assert real["title"]
    assert real["resource_id"]
    assert real["file_path"]

    # 2. Simulated Context Evidence
    assert "simulated_context" in sample_finding
    sim_ctx = sample_finding["simulated_context"]
    assert sim_ctx["is_simulated"] is True
    assert sim_ctx["context_source"] == "simulated_deployment_metadata"
    assert "environment" in sim_ctx
    assert "data_classification" in sim_ctx

    # 3. AI Prediction & Explainability
    assert "ai_prediction" in sample_finding
    ai_pred = sample_finding["ai_prediction"]
    assert ai_pred["predicted_tier"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert 0.0 <= ai_pred["ranking_score"] <= 100.0
    assert "tier_probabilities" in ai_pred
    assert len(ai_pred["tier_probabilities"]) == 4
    assert "supporting_factors" in ai_pred
    assert "explanation" in ai_pred
    assert "disclaimer" in ai_pred
    assert "non-calibrated" in ai_pred["disclaimer"].lower()

    # -------------------------------------------------------------------------
    # Step 10: Display actual model evaluation results
    # -------------------------------------------------------------------------
    eval_resp = client.get("/api/v1/evaluation")
    assert eval_resp.status_code == 200
    eval_metrics = eval_resp.json()

    assert "ranking_metrics" in eval_metrics or "ranking_evaluation" in eval_metrics
    assert "classification_metrics" in eval_metrics

    # Verify held-out metrics match actual model_evaluation_metrics.json
    eval_file = settings.RESULTS_DIR / "model_evaluation_metrics.json"
    assert eval_file.exists(), "Results file model_evaluation_metrics.json missing"
    with open(eval_file, "r", encoding="utf-8") as f:
        ground_truth_eval = json.load(f)

    expected_macro_f1 = ground_truth_eval["classification_metrics"]["proposed_xgboost_with_context"]["macro_f1"]
    actual_macro_f1 = eval_metrics["classification_metrics"]["proposed_xgboost_with_context"]["macro_f1"]
    assert actual_macro_f1 == expected_macro_f1, f"Mismatch in Macro F1: {actual_macro_f1} vs {expected_macro_f1}"

    # Also test /models/metrics alias
    metrics_alias = client.get("/api/v1/models/metrics")
    assert metrics_alias.status_code == 200
