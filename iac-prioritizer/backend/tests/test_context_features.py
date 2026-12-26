"""
Tests for Context Enrichment and Feature Extraction (backend/app/context_features.py).

Verifies:
- Missing metadata handling and explicit unknown representations.
- Duplicate findings handling and density calculation.
- Invalid context file robustness (malformed JSON, non-existent file).
- Inconsistent feature types prevention.
- Conformance with backend/data/feature_schema.json.
"""

import json
from pathlib import Path

import pytest

from app.context_features import (
    ContextStore,
    FeatureExtractor,
    FindingFeatureVector,
    ResourceContext,
)
from app.scanner import NormalizedFinding

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = PROJECT_ROOT / "backend" / "data"
FEATURE_SCHEMA_PATH = DATA_DIR / "feature_schema.json"


# ===========================================================================
# 1. Missing Metadata & Explicit Unknown Value Tests
# ===========================================================================

def test_missing_metadata_uses_explicit_unknowns():
    store = ContextStore()  # Empty context store
    extractor = FeatureExtractor()

    finding = NormalizedFinding(
        check_id="CKV_AWS_20",
        title="S3 Bucket has an ACL defined granting public read access",
        resource_id="aws_s3_bucket.unmapped_ghost_bucket",
        file_path="/unmapped.tf",
        severity="HIGH",
    )

    ctx, matched = store.get_context(finding.resource_id)
    assert matched is False
    assert ctx.environment == "unknown"
    assert ctx.data_classification == "unknown"
    assert ctx.business_criticality == "unknown"

    vector = extractor.extract_single(finding, context=ctx, is_context_provided=matched)

    # Context values must be explicitly encoded as -1 (unknown)
    assert vector.env_tier == -1
    assert vector.data_sensitivity == -1
    assert vector.business_criticality == -1
    assert vector.is_production == 0
    assert vector.has_sensitive_data == 0
    assert vector.compliance_scope == 0
    assert vector.context_is_provided == 0


def test_scanner_unspecified_severity_explicitly_represented():
    extractor = FeatureExtractor()
    finding = NormalizedFinding(
        check_id="CKV_AWS_53",
        title="Block public acls",
        resource_id="aws_s3_bucket.test",
        file_path="/test.tf",
        severity="UNSPECIFIED",
    )
    vector = extractor.extract_single(finding)
    assert vector.scanner_severity_num == 0
    assert vector.scanner_severity_unspecified == 1


# ===========================================================================
# 2. Duplicate Findings & Density Tests
# ===========================================================================

def test_duplicate_findings_deduplication_and_density():
    extractor = FeatureExtractor()

    duplicate_findings = [
        NormalizedFinding(
            check_id="CKV_AWS_20",
            title="S3 Bucket public read",
            resource_id="aws_s3_bucket.shared",
            file_path="/s3.tf",
            line_range=[1, 10],
            severity="HIGH",
        ),
        NormalizedFinding(
            check_id="CKV_AWS_20",
            title="S3 Bucket public read",
            resource_id="aws_s3_bucket.shared",
            file_path="/s3.tf",
            line_range=[1, 10],
            severity="HIGH",
        ),
        NormalizedFinding(
            check_id="CKV_AWS_19",
            title="S3 Bucket encryption missing",
            resource_id="aws_s3_bucket.shared",
            file_path="/s3.tf",
            line_range=[1, 10],
            severity="HIGH",
        ),
    ]

    # With deduplication enabled: exactly 2 unique findings should be extracted
    vectors_deduped = extractor.extract_batch(duplicate_findings, deduplicate=True)
    assert len(vectors_deduped) == 2
    # Density for aws_s3_bucket.shared is 2
    assert vectors_deduped[0].resource_finding_density == 2
    assert vectors_deduped[1].resource_finding_density == 2

    # Without deduplication: all 3 are processed
    vectors_raw = extractor.extract_batch(duplicate_findings, deduplicate=False)
    assert len(vectors_raw) == 3
    assert vectors_raw[0].resource_finding_density == 3


# ===========================================================================
# 3. Invalid Context File Robustness Tests
# ===========================================================================

def test_context_store_handles_missing_file(tmp_path):
    nonexistent = tmp_path / "does_not_exist.json"
    store = ContextStore.from_file(nonexistent)
    ctx, matched = store.get_context("aws_s3_bucket.test")
    assert matched is False
    assert ctx.environment == "unknown"


def test_context_store_handles_malformed_json(tmp_path):
    bad_json = tmp_path / "corrupt_context.json"
    bad_json.write_text("{ this is corrupt json syntax !!!")

    store = ContextStore.from_file(bad_json)
    ctx, matched = store.get_context("aws_s3_bucket.test")
    assert matched is False
    assert ctx.environment == "unknown"


def test_context_store_handles_invalid_data_types():
    corrupted_data = {
        "resources": {
            "aws_s3_bucket.test": {
                "environment": 12345,  # Expected string
                "compliance_scope": "not-a-bool",  # Expected bool
            }
        }
    }
    store = ContextStore(corrupted_data)
    ctx, matched = store.get_context("aws_s3_bucket.test")
    assert matched is True
    # Should convert or sanitize cleanly
    assert str(ctx.environment) == "12345"


# ===========================================================================
# 4. Inconsistent Feature Types & Schema Conformance Tests
# ===========================================================================

def test_feature_vector_strictly_matches_feature_schema():
    assert FEATURE_SCHEMA_PATH.exists(), f"Schema file not found at {FEATURE_SCHEMA_PATH}"
    with open(FEATURE_SCHEMA_PATH, "r", encoding="utf-8") as f:
        schema = json.load(f)

    required_properties = schema.get("required", [])
    properties = schema.get("properties", {})

    # Generate a sample feature vector
    extractor = FeatureExtractor()
    finding = NormalizedFinding(
        check_id="CKV_AWS_24",
        title="Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
        resource_id="aws_security_group.web",
        file_path="/sg.tf",
        severity="HIGH",
    )
    vector = extractor.extract_single(finding)
    vector_dict = vector.to_dict()

    # 1. All required schema fields must be present in feature vector
    for field in required_properties:
        assert field in vector_dict, f"Required schema property '{field}' missing from feature vector"

    # 2. Type validation
    for key, value in vector_dict.items():
        assert key in properties, f"Extra undocumented key '{key}' found in feature vector"
        prop = properties[key]
        expected_type = prop.get("type")

        if expected_type == "integer":
            assert isinstance(value, int), f"Field '{key}' expected int, got {type(value)}"
            if "minimum" in prop:
                assert value >= prop["minimum"], f"Field '{key}' ({value}) below minimum {prop['minimum']}"
            if "maximum" in prop:
                assert value <= prop["maximum"], f"Field '{key}' ({value}) above maximum {prop['maximum']}"
            if "enum" in prop:
                assert value in prop["enum"], f"Field '{key}' ({value}) not in allowed enum {prop['enum']}"
        elif expected_type == "string":
            assert isinstance(value, str), f"Field '{key}' expected str, got {type(value)}"
            if "enum" in prop:
                assert value in prop["enum"], f"Field '{key}' ('{value}') not in allowed enum {prop['enum']}"


def test_evidence_feature_extraction():
    extractor = FeatureExtractor()

    # Internet exposure evidence
    finding_open = NormalizedFinding(
        check_id="CKV_AWS_24",
        title="Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
        resource_id="aws_security_group.open",
        file_path="/sg.tf",
    )
    v1 = extractor.extract_single(finding_open)
    assert v1.is_internet_exposed_evidence == 1
    assert v1.finding_category == "network_exposure"

    # Encryption missing evidence
    finding_unenc = NormalizedFinding(
        check_id="CKV_AWS_3",
        title="Ensure all data stored in the EBS is securely encrypted",
        resource_id="aws_ebs_volume.disk",
        file_path="/ebs.tf",
    )
    v2 = extractor.extract_single(finding_unenc)
    assert v2.is_encryption_missing_evidence == 1
    assert v2.finding_category == "encryption"

    # IAM wildcard evidence
    finding_iam = NormalizedFinding(
        check_id="CKV_AWS_62",
        title="Ensure IAM policies that allow full administrative privileges are not created",
        resource_id="aws_iam_policy.admin",
        file_path="/iam.tf",
    )
    v3 = extractor.extract_single(finding_iam)
    assert v3.is_iam_wildcard_evidence == 1
    assert v3.finding_category == "iam_privilege"
