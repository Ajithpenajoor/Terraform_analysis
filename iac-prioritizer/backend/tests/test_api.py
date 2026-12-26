"""
FastAPI REST Endpoint Integration and Unit Tests.

Comprehensive test coverage for all required endpoints:
- GET /health
- POST /scan (successful scans, empty findings, scanner failures, missing models, invalid paths, database errors)
- GET /findings/{scan_id} (successful retrieval, 404 on missing ID, database errors)
- GET /scans (history retrieval, database errors)
- GET /model/info (metadata retrieval, missing model handling)
- GET /evaluation (research benchmark metrics, missing evaluation handling)
"""

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.core.config import settings
from app.main import app
from app.scanner import NormalizedFinding, ScanResult, ScanSummary


@pytest.fixture(scope="module")
def client():
    """Initializes TestClient context manager which executes lifespan (init_db)."""
    with TestClient(app) as test_client:
        yield test_client


# ---------------------------------------------------------------------------
# 1. Root & Health Endpoint Tests
# ---------------------------------------------------------------------------

def test_root_endpoint(client):
    resp = client.get("/")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "online"
    assert data["version"] == "1.0.0"


def test_health_check_endpoint(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] in ["healthy", "degraded"]
    assert "database" in data
    assert data["database"] == "connected"
    assert "scanner" in data
    assert "model" in data


def test_health_check_database_failure(client):
    with patch("app.api.v1.endpoints.AsyncSession.execute", side_effect=OperationalError("connection failed", None, None)):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "unhealthy"
        assert "unhealthy" in data["database"]


# ---------------------------------------------------------------------------
# 2. POST /scan Tests
# ---------------------------------------------------------------------------

def test_scan_successful_with_findings(client):
    """Verifies successful scan execution, context enrichment, and 3-tier contract."""
    mock_scan_res = ScanResult(
        success=True,
        target_path="terraform_samples/insecure/s3_public_access.tf",
        summary=ScanSummary(passed=2, failed=2, skipped=0, resource_count=4),
        findings=[
            NormalizedFinding(
                check_id="CKV_AWS_20",
                title="S3 Bucket has an ACL defined granting public read access",
                resource_id="aws_s3_bucket.public_data_lake",
                file_path="/terraform_samples/insecure/s3_public_access.tf",
                line_range=[14, 21],
                severity="HIGH",
                guideline="https://docs.prismacloud.io/ckv_aws_20",
            ),
            NormalizedFinding(
                check_id="CKV_AWS_18",
                title="Ensure S3 bucket has access logging enabled",
                resource_id="aws_s3_bucket.legacy_web_assets",
                file_path="/terraform_samples/insecure/s3_public_access.tf",
                line_range=[1, 10],
                severity="LOW",
            ),
        ],
        scan_duration_seconds=1.25,
    )

    with patch("app.api.v1.endpoints.scan_terraform", return_value=mock_scan_res):
        resp = client.post("/scan", json={"sample_name": "insecure"})
        assert resp.status_code == 200
        data = resp.json()

        assert data["status"] == "COMPLETED"
        assert len(data["findings"]) == 2
        assert data["summary"]["failed"] == 2

        # Validate Three-Tier Contract Separation
        top = data["findings"][0]
        assert "real_checkov_finding" in top
        assert "simulated_context" in top
        assert "ai_prediction" in top

        # Tier 1 checks
        assert top["real_checkov_finding"]["check_id"] in ["CKV_AWS_20", "CKV_AWS_18"]

        # Tier 2 checks: Clearly labeled simulated context
        assert top["simulated_context"]["is_simulated"] is True
        assert "simulated" in top["simulated_context"]["context_source"]

        # Tier 3 checks
        assert top["ai_prediction"]["predicted_tier"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        assert top["ai_prediction"]["ranking_score"] >= 0.0
        assert "disclaimer" in top["ai_prediction"]


def test_scan_empty_findings(client):
    """Verifies that a clean scan with 0 findings returns success and empty findings list."""
    mock_empty_res = ScanResult(
        success=True,
        target_path="terraform_samples/secure/s3_public_access.tf",
        summary=ScanSummary(passed=5, failed=0, skipped=0, resource_count=5),
        findings=[],
        scan_duration_seconds=0.85,
    )

    with patch("app.api.v1.endpoints.scan_terraform", return_value=mock_empty_res):
        resp = client.post("/scan", json={"sample_name": "secure"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "COMPLETED"
        assert data["summary"]["failed"] == 0
        assert data["summary"]["passed"] == 5
        assert len(data["findings"]) == 0


def test_scan_scanner_failure_honest_error(client):
    """Verifies honest 500 error when Checkov fails, without silent fallback to demo data."""
    mock_failed_res = ScanResult(
        success=False,
        target_path="terraform_samples/insecure/s3_public_access.tf",
        error_message="Checkov syntax error: unexpected token on line 42",
        scan_duration_seconds=0.5,
    )

    with patch("app.api.v1.endpoints.scan_terraform", return_value=mock_failed_res):
        resp = client.post("/scan", json={"sample_name": "insecure"})
        assert resp.status_code == 500
        data = resp.json()
        assert "execution failed" in data["detail"].lower()
        assert "syntax error" in data["detail"].lower()


def test_scan_scanner_unavailable(client):
    """Verifies honest 503 error when Checkov engine is not available."""
    with patch("app.api.v1.endpoints.is_checkov_available", return_value=False):
        resp = client.post("/scan", json={"sample_name": "insecure"})
        assert resp.status_code == 503
        data = resp.json()
        assert "checkov static scanner is unavailable" in data["detail"].lower()


def test_scan_missing_model_honest_error(client):
    """Verifies honest 503 error when trained model artifacts are missing."""
    with patch("app.api.v1.endpoints.is_model_available", return_value=False):
        resp = client.post("/scan", json={"sample_name": "insecure"})
        assert resp.status_code == 503
        data = resp.json()
        assert "trained risk prioritization model is unavailable" in data["detail"].lower()


def test_scan_invalid_paths(client):
    """Verifies 400 Bad Request on invalid, non-existent, or disallowed paths."""
    # 1. Missing both target_path and sample_name
    resp1 = client.post("/scan", json={})
    assert resp1.status_code == 400
    assert "must provide either" in resp1.json()["detail"].lower()

    # 2. Non-existent path
    resp2 = client.post("/scan", json={"target_path": "non_existent_dir_123/file.tf"})
    assert resp2.status_code == 400
    assert "validation failed" in resp2.json()["detail"].lower()

    # 3. Disallowed non-.tf file extension
    resp3 = client.post("/scan", json={"target_path": str(settings.BASE_DIR / "requirements.txt")})
    assert resp3.status_code == 400
    assert "not a valid terraform" in resp3.json()["detail"].lower()

    # 4. Path traversal outside project boundary
    resp4 = client.post("/scan", json={"target_path": "../../Windows/System32"})
    assert resp4.status_code == 400

    # 5. Invalid sample name
    resp5 = client.post("/scan", json={"sample_name": "unknown_sample_env"})
    assert resp5.status_code == 400
    assert "invalid sample_name" in resp5.json()["detail"].lower()


def test_scan_database_error(client):
    """Verifies honest 500 error when database raises an error during scan persistence."""
    mock_scan_res = ScanResult(
        success=True,
        target_path="terraform_samples/insecure/s3_public_access.tf",
        summary=ScanSummary(passed=1, failed=1, skipped=0, resource_count=1),
        findings=[
            NormalizedFinding(
                check_id="CKV_AWS_20",
                title="Public S3",
                resource_id="aws_s3_bucket.test",
                file_path="/s3.tf",
                severity="HIGH",
            )
        ],
        scan_duration_seconds=1.0,
    )

    with patch("app.api.v1.endpoints.scan_terraform", return_value=mock_scan_res):
        with patch.object(client.app, "state", create=True):
            with patch("app.api.v1.endpoints.AsyncSession.commit", side_effect=OperationalError("disk full", None, None)):
                resp = client.post("/scan", json={"sample_name": "insecure"})
                assert resp.status_code == 500
                assert "database error" in resp.json()["detail"].lower()


# ---------------------------------------------------------------------------
# 3. GET /findings/{scan_id} Tests
# ---------------------------------------------------------------------------

def test_get_findings_success_and_404(client):
    """Tests finding retrieval by scan_id and honest 404 for missing scans."""
    # First create a mock scan to populate SQLite
    mock_scan_res = ScanResult(
        success=True,
        target_path="terraform_samples/insecure/s3_public_access.tf",
        summary=ScanSummary(passed=1, failed=1, skipped=0, resource_count=1),
        findings=[
            NormalizedFinding(
                check_id="CKV_AWS_20",
                title="S3 Bucket public read access",
                resource_id="aws_s3_bucket.public_lake",
                file_path="/s3.tf",
                severity="HIGH",
            )
        ],
        scan_duration_seconds=0.9,
    )

    with patch("app.api.v1.endpoints.scan_terraform", return_value=mock_scan_res):
        create_resp = client.post("/scan", json={"sample_name": "insecure"})
        assert create_resp.status_code == 200
        scan_id = create_resp.json()["scan_id"]

    # Retrieve via /findings/{scan_id}
    findings_resp = client.get(f"/findings/{scan_id}")
    assert findings_resp.status_code == 200
    data = findings_resp.json()
    assert data["scan_id"] == scan_id
    assert len(data["findings"]) == 1
    assert data["findings"][0]["real_checkov_finding"]["check_id"] == "CKV_AWS_20"
    assert data["findings"][0]["simulated_context"]["is_simulated"] is True

    # Also verify backward-compatible /scans/{scan_id}
    scans_resp = client.get(f"/scans/{scan_id}")
    assert scans_resp.status_code == 200
    assert scans_resp.json()["scan_id"] == scan_id

    # Test 404 on non-existent scan ID
    missing_resp = client.get("/findings/non-existent-uuid-9999")
    assert missing_resp.status_code == 404
    assert "not found" in missing_resp.json()["detail"].lower()


def test_get_findings_database_error(client):
    """Tests honest 500 error when database fails during finding retrieval."""
    with patch("app.api.v1.endpoints.AsyncSession.execute", side_effect=OperationalError("db locked", None, None)):
        resp = client.get("/findings/any-scan-id")
        assert resp.status_code == 500
        assert "database error" in resp.json()["detail"].lower()


# ---------------------------------------------------------------------------
# 4. GET /scans Tests
# ---------------------------------------------------------------------------

def test_get_scans_history(client):
    resp = client.get("/scans")
    assert resp.status_code == 200
    scans = resp.json()
    assert isinstance(scans, list)
    if len(scans) > 0:
        first = scans[0]
        assert "scan_id" in first
        assert "target_path" in first
        assert "status" in first


def test_get_scans_database_error(client):
    with patch("app.api.v1.endpoints.AsyncSession.execute", side_effect=OperationalError("db timeout", None, None)):
        resp = client.get("/scans")
        assert resp.status_code == 500
        assert "database error" in resp.json()["detail"].lower()


# ---------------------------------------------------------------------------
# 5. GET /model/info Tests
# ---------------------------------------------------------------------------

def test_get_model_info_success(client):
    resp = client.get("/model/info")
    assert resp.status_code == 200
    data = resp.json()
    assert data["is_model_available"] is True
    assert data["model_version"] == "1.0.0"
    assert "algorithm" in data
    assert "feature_importances" in data


def test_get_model_info_missing_model(client):
    """Verifies honest 503 error when model metadata or artifacts are missing."""
    with patch("pathlib.Path.exists", return_value=False):
        resp = client.get("/model/info")
        assert resp.status_code == 503
        data = resp.json()
        assert "unavailable" in data["detail"].lower()


# ---------------------------------------------------------------------------
# 6. GET /evaluation Tests
# ---------------------------------------------------------------------------

def test_get_evaluation_benchmarks_success(client):
    resp = client.get("/evaluation")
    assert resp.status_code == 200
    data = resp.json()
    assert "ranking_metrics" in data
    assert "classification_metrics" in data
    assert "checkov_base_severity" in data["ranking_metrics"]
    assert "xgboost_with_context" in data["ranking_metrics"]


def test_get_evaluation_missing_file(client):
    with patch("pathlib.Path.exists", return_value=False):
        resp = client.get("/evaluation")
        assert resp.status_code == 503
        data = resp.json()
        assert "benchmarks are unavailable" in data["detail"].lower()


# ---------------------------------------------------------------------------
# 7. GET /research/experiments Tests (Step 7)
# ---------------------------------------------------------------------------

def test_get_research_experiments_success(client):
    """Verifies retrieval of controlled experiment analytics and hybrid dataset metrics."""
    resp = client.get("/api/v1/research/experiments")
    assert resp.status_code == 200
    data = resp.json()
    assert data["is_available"] is True
    assert "dataset_summary" in data
    assert "experiments" in data
    assert "splits" in data
    assert "research_highlights" in data

    # Dataset summary assertions
    ds = data["dataset_summary"]
    assert ds["synthetic_record_count"] == 1500
    assert ds["approved_real_label_count"] == 180
    assert ds["excluded_unlabelled_count"] == 966
    assert ds["hybrid_dataset_total_count"] == 1680

    # Experiments assertions
    exps = data["experiments"]
    assert "experiment_a" in exps
    assert "experiment_b" in exps
    assert "experiment_c" in exps

    # Highlights
    hl = data["research_highlights"]
    assert hl["f1_delta"] > 0  # Exp C improves over Exp B
    assert hl["ndcg_delta"] > 0
    assert hl["full_context_f1_c"] > hl["sast_only_f1_c"]


def test_get_research_experiments_unavailable_when_missing(client):
    """Verifies graceful unavailable response without fabricating data when files are missing."""
    with patch("pathlib.Path.exists", return_value=False):
        resp = client.get("/api/v1/research/experiments")
        assert resp.status_code == 200
        data = resp.json()
        assert data["is_available"] is False
        assert "unavailable" in data["detail"].lower()
