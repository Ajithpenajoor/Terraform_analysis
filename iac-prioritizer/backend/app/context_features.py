"""
Context Enrichment and Feature Extraction Module.

Extracts evidence-based static features from Checkov findings and merges them with
simulated organizational context (environment, data sensitivity, exposure).
Guarantees identical feature extraction across training and inference to prevent target leakage.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple, Union

import pandas as pd
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.scanner import NormalizedFinding

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Numerical Encodings & Constants
# ---------------------------------------------------------------------------

SEVERITY_MAP: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNSPECIFIED": 0,
    "NONE": 0,
}

ENV_TIER_MAP: dict[str, int] = {
    "production": 3,
    "prod": 3,
    "staging": 2,
    "stage": 2,
    "development": 1,
    "dev": 1,
    "sandbox": 0,
    "test": 0,
    "unknown": -1,
}

DATA_SENSITIVITY_MAP: dict[str, int] = {
    "restricted": 3,
    "confidential": 2,
    "internal": 1,
    "public": 0,
    "unknown": -1,
}

CRITICALITY_MAP: dict[str, int] = {
    "critical": 3,
    "high": 2,
    "medium": 1,
    "low": 0,
    "unknown": -1,
}

RESOURCE_GROUPS = ["s3", "iam", "security_group", "rds", "ebs", "other"]
FINDING_CATEGORIES = [
    "public_access",
    "encryption",
    "iam_privilege",
    "network_exposure",
    "general_hygiene",
    "other",
]


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class ResourceContext(BaseModel):
    """Simulated metadata for an individual cloud infrastructure resource."""
    model_config = ConfigDict(extra="ignore")

    environment: str = Field(default="unknown")
    data_classification: str = Field(default="unknown")
    business_criticality: str = Field(default="unknown")
    compliance_scope: bool = Field(default=False)
    internet_facing: Union[bool, str] = Field(default="unknown")
    owner_team: str = Field(default="unassigned")

    @field_validator("environment", "data_classification", "business_criticality", "owner_team", mode="before")
    @classmethod
    def _coerce_str(cls, v: Any) -> str:
        if v is None:
            return "unknown"
        return str(v).strip()

    @field_validator("compliance_scope", mode="before")
    @classmethod
    def _coerce_bool(cls, v: Any) -> bool:
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.lower() in ("true", "1", "yes")
        if isinstance(v, (int, float)):
            return bool(v)
        return False


class FindingFeatureVector(BaseModel):
    """
    Unified feature vector representing evidence from static analysis and
    simulated deployment context. Strictly free of training target labels.
    """
    model_config = ConfigDict(extra="forbid")

    # Scanner Evidence Features
    scanner_severity_num: int = Field(ge=0, le=4)
    scanner_severity_unspecified: int = Field(ge=0, le=1)
    resource_type_group: str
    finding_category: str
    is_internet_exposed_evidence: int = Field(ge=0, le=1)
    is_encryption_missing_evidence: int = Field(ge=0, le=1)
    is_iam_wildcard_evidence: int = Field(ge=0, le=1)
    resource_finding_density: int = Field(ge=1)
    lines_of_code: int = Field(ge=0)

    # Simulated Context Features
    env_tier: int = Field(ge=-1, le=3)
    data_sensitivity: int = Field(ge=-1, le=3)
    business_criticality: int = Field(ge=-1, le=3)
    is_production: int = Field(ge=0, le=1)
    has_sensitive_data: int = Field(ge=0, le=1)
    compliance_scope: int = Field(ge=0, le=1)
    context_is_provided: int = Field(ge=0, le=1)

    def to_dict(self) -> dict[str, Any]:
        """Convert feature vector to dictionary."""
        return self.model_dump()


# ---------------------------------------------------------------------------
# Context Store
# ---------------------------------------------------------------------------

class ContextStore:
    """Loads and matches resource context from local JSON configurations."""

    def __init__(self, context_data: Optional[dict[str, Any]] = None):
        self.resources: dict[str, ResourceContext] = {}
        self.default_fallback = ResourceContext()

        if context_data:
            self._load_from_dict(context_data)

    @classmethod
    def from_file(cls, json_path: Union[str, Path]) -> ContextStore:
        """Loads a ContextStore from a JSON file path safely."""
        path = Path(json_path)
        if not path.exists():
            logger.warning(f"Context file '{path}' not found. Using default empty fallback context.")
            return cls()

        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return cls(data)
        except Exception as exc:
            logger.warning(f"Failed to parse context file '{path}': {exc}. Using default fallback.")
            return cls()

    def _load_from_dict(self, data: dict[str, Any]) -> None:
        """Parses dictionary into fallback and resource context objects."""
        if not isinstance(data, dict):
            logger.warning(f"Invalid context format: expected dict, got {type(data)}. Using defaults.")
            return

        fallback_raw = data.get("default_fallback", {})
        if isinstance(fallback_raw, dict):
            try:
                self.default_fallback = ResourceContext(**fallback_raw)
            except Exception as e:
                logger.warning(f"Invalid default fallback context: {e}. Using base defaults.")

        raw_resources = data.get("resources", {})
        if isinstance(raw_resources, dict):
            for res_id, res_meta in raw_resources.items():
                if isinstance(res_meta, dict):
                    try:
                        self.resources[str(res_id).strip()] = ResourceContext(**res_meta)
                    except Exception as e:
                        logger.warning(f"Skipping corrupt resource context for '{res_id}': {e}")

    def get_context(self, resource_id: str) -> tuple[ResourceContext, bool]:
        """
        Retrieves context for a given resource identifier.
        Returns: (ResourceContext, is_explicitly_matched: bool)
        """
        clean_id = str(resource_id).strip()
        if clean_id in self.resources:
            return self.resources[clean_id], True

        # Try prefix matching (e.g., if subresource aws_s3_bucket_acl matches parent aws_s3_bucket)
        for registered_id, context in self.resources.items():
            if registered_id.startswith("aws_s3_bucket.") and clean_id.startswith(registered_id):
                return context, True

        return self.default_fallback.model_copy(), False


# ---------------------------------------------------------------------------
# Feature Extraction Engine
# ---------------------------------------------------------------------------

class FeatureExtractor:
    """
    Deterministic feature extractor transforming NormalizedFinding objects
    and ResourceContext into validated FindingFeatureVector models.
    """

    @staticmethod
    def infer_resource_type_group(resource_id: str) -> str:
        """Categorizes resource into high-level cloud component families."""
        res = resource_id.lower()
        if "s3" in res:
            return "s3"
        elif "iam" in res:
            return "iam"
        elif "security_group" in res or "_sg" in res:
            return "security_group"
        elif "db_instance" in res or "rds" in res:
            return "rds"
        elif "ebs" in res or "volume" in res:
            return "ebs"
        return "other"

    @staticmethod
    def infer_finding_category(finding: NormalizedFinding) -> str:
        """Infers security category based on Checkov IDs, title, and metadata."""
        cid = finding.check_id.upper()
        title = finding.title.lower()
        cat = (finding.category or "").lower()

        # 1. Public Access
        if (
            cid in ["CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_56", "CKV_AWS_20", "CKV_AWS_70"]
            or "public access" in title
            or "public read" in title
            or "public acl" in title
        ):
            return "public_access"

        # 2. Encryption
        if (
            cid in ["CKV_AWS_3", "CKV_AWS_16", "CKV_AWS_19", "CKV_AWS_145", "CKV_AWS_189"]
            or "encrypt" in title
            or "encryption" in cat
            or "kms" in title
        ):
            return "encryption"

        # 3. IAM Privileges
        if (
            cid in ["CKV_AWS_1", "CKV_AWS_62", "CKV_AWS_63", "CKV_AWS_286", "CKV_AWS_287", "CKV_AWS_288", "CKV_AWS_289", "CKV_AWS_290", "CKV_AWS_355"]
            or "iam" in cat
            or "privilege" in title
            or "wildcard" in title
            or "credentials exposure" in title
        ):
            return "iam_privilege"

        # 4. Network Exposure
        if (
            cid in ["CKV_AWS_24", "CKV_AWS_25", "CKV_AWS_260", "CKV_AWS_277", "CKV_AWS_382"]
            or "security group" in title
            or "ingress" in title
            or "egress" in title
            or "port" in title
        ):
            return "network_exposure"

        # 5. General Hygiene
        if (
            cid in ["CKV_AWS_18", "CKV_AWS_21", "CKV_AWS_118", "CKV_AWS_129", "CKV_AWS_144", "CKV_AWS_157", "CKV_AWS_226", "CKV2_AWS_61", "CKV2_AWS_62"]
            or "logging" in title
            or "versioning" in title
            or "monitoring" in title
            or "minor upgrade" in title
            or "lifecycle" in title
        ):
            return "general_hygiene"

        return "other"

    @staticmethod
    def extract_internet_exposure_evidence(finding: NormalizedFinding) -> int:
        """Extracts configuration evidence of direct internet exposure."""
        text = f"{finding.title} {finding.check_id}".lower()
        if any(term in text for term in ["0.0.0.0", "public-read", "publicly_accessible", "publicly accessible", "block public", "principal:*", "any principal"]):
            return 1

        # Check code block for exposure indicators
        if finding.code_block:
            for line in finding.code_block:
                if len(line) >= 2 and isinstance(line[1], str):
                    code_line = line[1].lower()
                    if "0.0.0.0/0" in code_line or "publicly_accessible = true" in code_line or 'acl = "public-read"' in code_line:
                        return 1
        return 0

    @staticmethod
    def extract_encryption_missing_evidence(finding: NormalizedFinding) -> int:
        """Extracts evidence that encryption at rest is missing or disabled."""
        text = f"{finding.title} {finding.check_id}".lower()
        if any(term in text for term in ["encrypted", "encryption", "kms", "sse", "server-side-encryption"]):
            return 1
        return 0

    @staticmethod
    def extract_iam_wildcard_evidence(finding: NormalizedFinding) -> int:
        """Extracts evidence of wildcard administrative actions or resources."""
        text = f"{finding.title} {finding.check_id}".lower()
        if any(term in text for term in ["wildcard", "*-*", "full administrative", "unrestricted", "privilege escalation"]):
            return 1
        return 0

    @staticmethod
    def calculate_lines_of_code(finding: NormalizedFinding) -> int:
        """Computes offending lines of code count."""
        if finding.code_block and isinstance(finding.code_block, list):
            return len(finding.code_block)
        if finding.line_range and len(finding.line_range) >= 2:
            return max(0, finding.line_range[1] - finding.line_range[0] + 1)
        return 0

    def extract_single(
        self,
        finding: NormalizedFinding,
        context: Optional[ResourceContext] = None,
        is_context_provided: bool = False,
        resource_density: int = 1,
    ) -> FindingFeatureVector:
        """Extracts a complete FindingFeatureVector from a finding and context."""
        ctx = context or ResourceContext()

        # Severity
        sev_str = (finding.severity or "UNSPECIFIED").strip().upper()
        sev_num = SEVERITY_MAP.get(sev_str, 0)
        sev_unspec = 1 if sev_num == 0 else 0

        # Categoricals
        res_group = self.infer_resource_type_group(finding.resource_id)
        if res_group not in RESOURCE_GROUPS:
            res_group = "other"

        cat = self.infer_finding_category(finding)
        if cat not in FINDING_CATEGORIES:
            cat = "other"

        # Evidence
        inet_ev = self.extract_internet_exposure_evidence(finding)
        enc_ev = self.extract_encryption_missing_evidence(finding)
        iam_ev = self.extract_iam_wildcard_evidence(finding)
        loc = self.calculate_lines_of_code(finding)

        # Context features
        env_raw = str(ctx.environment).lower().strip()
        env_tier = ENV_TIER_MAP.get(env_raw, -1)

        data_raw = str(ctx.data_classification).lower().strip()
        data_sens = DATA_SENSITIVITY_MAP.get(data_raw, -1)

        crit_raw = str(ctx.business_criticality).lower().strip()
        crit = CRITICALITY_MAP.get(crit_raw, -1)

        is_prod = 1 if env_tier == 3 else 0
        has_sens = 1 if data_sens in [2, 3] else 0
        compliance = 1 if ctx.compliance_scope is True else 0
        ctx_flag = 1 if is_context_provided else 0

        return FindingFeatureVector(
            scanner_severity_num=sev_num,
            scanner_severity_unspecified=sev_unspec,
            resource_type_group=res_group,
            finding_category=cat,
            is_internet_exposed_evidence=inet_ev,
            is_encryption_missing_evidence=enc_ev,
            is_iam_wildcard_evidence=iam_ev,
            resource_finding_density=max(1, resource_density),
            lines_of_code=loc,
            env_tier=env_tier,
            data_sensitivity=data_sens,
            business_criticality=crit,
            is_production=is_prod,
            has_sensitive_data=has_sens,
            compliance_scope=compliance,
            context_is_provided=ctx_flag,
        )

    def extract_batch(
        self,
        findings: list[NormalizedFinding],
        context_store: Optional[ContextStore] = None,
        deduplicate: bool = True,
    ) -> list[FindingFeatureVector]:
        """
        Extracts feature vectors for a list of findings.
        Handles duplicate findings and computes resource finding density.
        """
        store = context_store or ContextStore()

        # Deduplication handling if requested
        processed_findings = findings
        if deduplicate:
            seen_keys = set()
            unique_findings = []
            for f in findings:
                key = (f.check_id, f.resource_id, f.file_path, tuple(f.line_range))
                if key not in seen_keys:
                    seen_keys.add(key)
                    unique_findings.append(f)
            processed_findings = unique_findings

        # Calculate density (finding count per resource block)
        density_map: dict[str, int] = {}
        for f in processed_findings:
            density_map[f.resource_id] = density_map.get(f.resource_id, 0) + 1

        feature_vectors: list[FindingFeatureVector] = []
        for f in processed_findings:
            ctx, matched = store.get_context(f.resource_id)
            density = density_map.get(f.resource_id, 1)
            vector = self.extract_single(
                finding=f,
                context=ctx,
                is_context_provided=matched,
                resource_density=density,
            )
            feature_vectors.append(vector)

        return feature_vectors

    @staticmethod
    def to_dataframe(feature_vectors: list[FindingFeatureVector]) -> pd.DataFrame:
        """Converts feature vectors into a clean Pandas DataFrame."""
        if not feature_vectors:
            # Empty dataframe with matching columns
            columns = list(FindingFeatureVector.model_fields.keys())
            return pd.DataFrame(columns=columns)
        return pd.DataFrame([v.to_dict() for v in feature_vectors])
