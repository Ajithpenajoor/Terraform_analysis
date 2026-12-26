"""
Synthetic Dataset Generator for IaC Risk Prioritization.

Generates reproducible, evidence-based synthetic training data and labels for
supervised machine learning.
Guarantees identical feature representation to production inference to eliminate target leakage.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import random
from typing import Any, Dict, List, Optional, Tuple
from typing import Optional, Union
import numpy as np
import pandas as pd

from app.context_features import (
    CRITICALITY_MAP,
    DATA_SENSITIVITY_MAP,
    ENV_TIER_MAP,
    FINDING_CATEGORIES,
    FindingFeatureVector,
    RESOURCE_GROUPS,
    SEVERITY_MAP,
)

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Representative realistic check templates for synthesis
CHECK_TEMPLATES = [
    {
        "check_id": "CKV_AWS_20",
        "title": "S3 Bucket has an ACL defined granting public READ access",
        "resource_group": "s3",
        "finding_category": "public_access",
        "default_severity": "HIGH",
        "is_internet_exposed": 1,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_53",
        "title": "Ensure S3 bucket has block public ACLs enabled",
        "resource_group": "s3",
        "finding_category": "public_access",
        "default_severity": "MEDIUM",
        "is_internet_exposed": 1,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_19",
        "title": "Ensure S3 bucket has server-side-encryption enabled",
        "resource_group": "s3",
        "finding_category": "encryption",
        "default_severity": "HIGH",
        "is_internet_exposed": 0,
        "is_encryption_missing": 1,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_18",
        "title": "Ensure the S3 bucket has access logging enabled",
        "resource_group": "s3",
        "finding_category": "general_hygiene",
        "default_severity": "LOW",
        "is_internet_exposed": 0,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_21",
        "title": "Ensure all data stored in the S3 bucket have versioning enabled",
        "resource_group": "s3",
        "finding_category": "general_hygiene",
        "default_severity": "LOW",
        "is_internet_exposed": 0,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_24",
        "title": "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
        "resource_group": "security_group",
        "finding_category": "network_exposure",
        "default_severity": "HIGH",
        "is_internet_exposed": 1,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_260",
        "title": "Ensure no security groups allow unrestricted ingress from 0.0.0.0:0 to all ports",
        "resource_group": "security_group",
        "finding_category": "network_exposure",
        "default_severity": "CRITICAL",
        "is_internet_exposed": 1,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_3",
        "title": "Ensure all data stored in the EBS is securely encrypted",
        "resource_group": "ebs",
        "finding_category": "encryption",
        "default_severity": "MEDIUM",
        "is_internet_exposed": 0,
        "is_encryption_missing": 1,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_16",
        "title": "Ensure all data stored in RDS is encrypted at rest",
        "resource_group": "rds",
        "finding_category": "encryption",
        "default_severity": "HIGH",
        "is_internet_exposed": 0,
        "is_encryption_missing": 1,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_17",
        "title": "Ensure all data stored in RDS is not publicly accessible",
        "resource_group": "rds",
        "finding_category": "public_access",
        "default_severity": "CRITICAL",
        "is_internet_exposed": 1,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 0,
    },
    {
        "check_id": "CKV_AWS_62",
        "title": "Ensure IAM policies that allow full administrative privileges are not created",
        "resource_group": "iam",
        "finding_category": "iam_privilege",
        "default_severity": "CRITICAL",
        "is_internet_exposed": 0,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 1,
    },
    {
        "check_id": "CKV_AWS_288",
        "title": "Ensure IAM policies does not allow data exfiltration",
        "resource_group": "iam",
        "finding_category": "iam_privilege",
        "default_severity": "HIGH",
        "is_internet_exposed": 0,
        "is_encryption_missing": 0,
        "is_iam_wildcard": 1,
    },
]


def calculate_ground_truth_risk(
    features: FindingFeatureVector,
    rng: np.random.RandomState,
    add_noise: bool = True,
) -> tuple[float, str]:
    """
    Computes ground truth risk priority score and discrete priority tier.

    Incorporates:
    - Base static severity.
    - Environmental exposure & blast radius.
    - Contextual dampening (e.g. dev/sandbox with public data lowers priority).
    - Contextual elevation (e.g. low severity on exposed prod with sensitive data elevates priority).
    - Realistic non-linear interaction terms and stochastic variance.
    """
    # 1. Base Static Vulnerability Score (0 to 35 pts)
    base_score = 0.0
    if features.scanner_severity_num == 4:  # CRITICAL
        base_score = 35.0
    elif features.scanner_severity_num == 3:  # HIGH
        base_score = 27.0
    elif features.scanner_severity_num == 2:  # MEDIUM
        base_score = 17.0
    elif features.scanner_severity_num == 1:  # LOW
        base_score = 8.0
    else:  # UNSPECIFIED
        base_score = 12.0

    # 2. Environmental Tier Modifier (0 to 25 pts)
    env_modifier = 0.0
    if features.env_tier == 3:  # production
        env_modifier = 25.0
    elif features.env_tier == 2:  # staging
        env_modifier = 15.0
    elif features.env_tier == 1:  # development
        env_modifier = 5.0
    elif features.env_tier == 0:  # sandbox
        env_modifier = 0.0
    else:  # unknown
        env_modifier = 10.0

    # 3. Data Sensitivity Modifier (0 to 20 pts)
    data_modifier = 0.0
    if features.data_sensitivity == 3:  # restricted
        data_modifier = 20.0
    elif features.data_sensitivity == 2:  # confidential
        data_modifier = 15.0
    elif features.data_sensitivity == 1:  # internal
        data_modifier = 8.0
    elif features.data_sensitivity == 0:  # public
        data_modifier = 0.0
    else:  # unknown
        data_modifier = 6.0

    # 4. Criticality & Compliance Modifier (0 to 18 pts)
    crit_modifier = 0.0
    if features.business_criticality == 3:  # critical
        crit_modifier += 10.0
    elif features.business_criticality == 2:  # high
        crit_modifier += 7.0
    elif features.business_criticality == 1:  # medium
        crit_modifier += 3.0

    if features.compliance_scope == 1:
        crit_modifier += 8.0

    # 5. Direct Attack Surface & Technical Impact
    exposure_modifier = 0.0
    if features.is_internet_exposed_evidence == 1:
        exposure_modifier += 12.0
    if features.is_iam_wildcard_evidence == 1:
        exposure_modifier += 10.0
    if features.is_encryption_missing_evidence == 1:
        exposure_modifier += 6.0

    # Density (compound risk from co-located vulnerabilities)
    density_modifier = min(10.0, (features.resource_finding_density - 1) * 2.0)

    # 6. Non-Linear Interaction Terms (Elevations & Dampenings)
    interaction_term = 0.0

    # High-Risk Convergence: Production + Sensitive Data + Internet Exposed
    if (
        features.is_production == 1
        and features.has_sensitive_data == 1
        and features.is_internet_exposed_evidence == 1
    ):
        interaction_term += 15.0

    # Strong Attenuation: Sandbox / Dev environment with Public data
    if features.env_tier in [0, 1] and features.data_sensitivity == 0:
        interaction_term -= 22.0

    # Sum raw score
    raw_score = (
        base_score
        + env_modifier
        + data_modifier
        + crit_modifier
        + exposure_modifier
        + density_modifier
        + interaction_term
    )

    # Add realistic stochastic variance so labels do not guarantee trivial linear separability
    if add_noise:
        noise = rng.normal(loc=0.0, scale=3.5)
        raw_score += noise

    # Clip to boundary [0.0, 100.0]
    final_score = float(np.clip(raw_score, 0.0, 100.0))
    rounded_score = round(final_score, 2)

    # Assign discrete priority tier
    if rounded_score >= 75.0:
        tier = "CRITICAL"
    elif rounded_score >= 55.0:
        tier = "HIGH"
    elif rounded_score >= 30.0:
        tier = "MEDIUM"
    else:
        tier = "LOW"

    return rounded_score, tier


def generate_synthetic_record(
    template: dict[str, Any],
    rng: np.random.RandomState,
    force_elevation: bool = False,
    force_demotion: bool = False,
) -> tuple[FindingFeatureVector, float, str]:
    """Generates a single synthetic feature vector and target labels."""
    # Scanner severity
    if force_elevation:
        sev_str = "LOW"
    elif force_demotion:
        sev_str = "CRITICAL"
    else:
        # Occasionally simulate missing severity
        if rng.rand() < 0.15:
            sev_str = "UNSPECIFIED"
        else:
            sev_str = template["default_severity"]

    sev_num = SEVERITY_MAP.get(sev_str, 0)
    sev_unspec = 1 if sev_num == 0 else 0

    # Context attributes
    if force_elevation:
        env_tier = 3  # production
        data_sens = 3  # restricted
        crit = 3  # critical
        compliance = 1
        ctx_provided = 1
        density = rng.randint(3, 8)
        loc = rng.randint(20, 50)
    elif force_demotion:
        env_tier = 0  # sandbox
        data_sens = 0  # public
        crit = 0  # low
        compliance = 0
        ctx_provided = 1
        density = 1
        loc = rng.randint(5, 15)
    else:
        # Realistic empirical distributions
        ctx_provided = 1 if rng.rand() < 0.85 else 0
        if ctx_provided:
            env_tier = int(rng.choice([3, 2, 1, 0], p=[0.40, 0.25, 0.25, 0.10]))
            data_sens = int(rng.choice([3, 2, 1, 0], p=[0.20, 0.35, 0.30, 0.15]))
            crit = int(rng.choice([3, 2, 1, 0], p=[0.20, 0.40, 0.30, 0.10]))
            compliance = 1 if rng.rand() < 0.35 else 0
        else:
            env_tier = -1
            data_sens = -1
            crit = -1
            compliance = 0

        density = int(rng.geometric(p=0.4))
        loc = int(rng.randint(6, 60))

    is_prod = 1 if env_tier == 3 else 0
    has_sens = 1 if data_sens in [2, 3] else 0

    features = FindingFeatureVector(
        scanner_severity_num=sev_num,
        scanner_severity_unspecified=sev_unspec,
        resource_type_group=template["resource_group"],
        finding_category=template["finding_category"],
        is_internet_exposed_evidence=template["is_internet_exposed"],
        is_encryption_missing_evidence=template["is_encryption_missing"],
        is_iam_wildcard_evidence=template["is_iam_wildcard"],
        resource_finding_density=max(1, density),
        lines_of_code=loc,
        env_tier=env_tier,
        data_sensitivity=data_sens,
        business_criticality=crit,
        is_production=is_prod,
        has_sensitive_data=has_sens,
        compliance_scope=compliance,
        context_is_provided=ctx_provided,
    )

    risk_score, priority_tier = calculate_ground_truth_risk(features, rng)
    return features, risk_score, priority_tier


def generate_synthetic_dataset(
    num_samples: int = 1500,
    seed: int = 42,
    output_csv_path: Optional[ Union [str, Path]] = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """
    Generates a full synthetic training dataset with documented risk labels.

    Explicitly includes:
    - Contextual elevations (scanner LOW/UNSPECIFIED elevated to HIGH/CRITICAL).
    - Contextual demotions (scanner HIGH/CRITICAL demoted to LOW/MEDIUM).
    - Zero target leakage: feature columns strictly match FindingFeatureVector.
    """
    rng = np.random.RandomState(seed)
    random.seed(seed)

    records: list[dict[str, Any]] = []

    # Number of targeted divergence cases
    elevations_count = int(num_samples * 0.15)
    demotions_count = int(num_samples * 0.15)
    standard_count = num_samples - elevations_count - demotions_count

    # 1. Elevated Contextual Priority Cases
    for _ in range(elevations_count):
        template = rng.choice(CHECK_TEMPLATES)
        features, score, tier = generate_synthetic_record(template, rng, force_elevation=True)
        row = features.to_dict()
        row["scenario_group"] = f"{template['check_id']}_{template['resource_group']}"
        row["synthetic_sample_type"] = "contextually_elevated"
        row["target_risk_score"] = score
        row["target_priority_tier"] = tier
        records.append(row)

    # 2. Demoted Contextual Priority Cases
    for _ in range(demotions_count):
        template = rng.choice(CHECK_TEMPLATES)
        features, score, tier = generate_synthetic_record(template, rng, force_demotion=True)
        row = features.to_dict()
        row["scenario_group"] = f"{template['check_id']}_{template['resource_group']}"
        row["synthetic_sample_type"] = "contextually_demoted"
        row["target_risk_score"] = score
        row["target_priority_tier"] = tier
        records.append(row)

    # 3. Standard Distributed Cases
    for _ in range(standard_count):
        template = rng.choice(CHECK_TEMPLATES)
        features, score, tier = generate_synthetic_record(template, rng)
        row = features.to_dict()
        row["scenario_group"] = f"{template['check_id']}_{template['resource_group']}"
        row["synthetic_sample_type"] = "standard_synthetic"
        row["target_risk_score"] = score
        row["target_priority_tier"] = tier
        records.append(row)

    # Shuffle dataset
    rng.shuffle(records)
    df = pd.DataFrame(records)

    metadata = {
        "dataset_name": "Synthetic_IaC_Misconfiguration_Risk_Training_Dataset",
        "is_synthetic": True,
        "sample_count": len(df),
        "random_seed": seed,
        "tier_distribution": df["target_priority_tier"].value_counts().to_dict(),
        "sample_type_distribution": df["synthetic_sample_type"].value_counts().to_dict(),
        "mean_risk_score": round(float(df["target_risk_score"].mean()), 2),
        "std_risk_score": round(float(df["target_risk_score"].std()), 2),
    }

    if output_csv_path:
        out_path = Path(output_csv_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(out_path, index=False)
        meta_path = out_path.with_suffix(".meta.json")
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)
        logger.info(f"Saved synthetic dataset to {out_path} and metadata to {meta_path}")

    return df, metadata


if __name__ == "__main__":
    target_csv = DATA_DIR / "synthetic_training_dataset.csv"
    df, meta = generate_synthetic_dataset(num_samples=1500, seed=42, output_csv_path=target_csv)
    print(f"Generated {len(df)} synthetic records.")
    print("Metadata:", json.dumps(meta, indent=2))
