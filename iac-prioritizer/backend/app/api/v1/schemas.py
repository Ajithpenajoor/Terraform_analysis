"""
API Pydantic Schemas for Request and Response Models.

Enforces strict three-tier data contract separation:
1. real_checkov_finding: Authentic static scan findings.
2. simulated_context: Clearly labeled deployment metadata and business posture.
3. ai_prediction: XGBoost prioritization inference and queue ranking.
"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class RealCheckovFinding(BaseModel):
    model_config = ConfigDict(extra="ignore")

    check_id: str
    title: str
    resource_id: str
    file_path: str
    line_range: list[int] = Field(default_factory=list)
    base_severity: str = "UNSPECIFIED"
    guideline: Optional[str] = None
    code_block: Optional[list[Any]] = None


class SimulatedContext(BaseModel):
    model_config = ConfigDict(extra="ignore")

    is_simulated: bool = True
    context_source: str = "simulated_deployment_metadata"
    environment: str = "unknown"
    data_classification: str = "unknown"
    business_criticality: str = "unknown"
    compliance_scope: bool = False
    internet_facing: Any = "unknown"
    is_context_provided: bool = False


class AIPrediction(BaseModel):
    model_config = ConfigDict(extra="ignore")

    predicted_tier: str
    ranking_score: float
    tier_probabilities: dict[str, float] = Field(default_factory=dict)
    supporting_factors: list[dict[str, Any]] = Field(default_factory=list)
    severity_shift: str = "CONCORDANT"
    explanation: Optional[str] = None
    disclaimer: str = (
        "Ranking score is a non-calibrated relative prioritization index for sorting triage queues, "
        "not an empirical statistical probability."
    )


class PrioritizedFindingItem(BaseModel):
    model_config = ConfigDict(extra="ignore")

    finding_id: str
    real_checkov_finding: RealCheckovFinding
    simulated_context: SimulatedContext
    ai_prediction: AIPrediction


class ScanSummaryResponse(BaseModel):
    passed: int
    failed: int
    skipped: int
    total_resources: int
    duration_seconds: float


class ScanTriggerRequest(BaseModel):
    sample_name: Optional[str] = Field(
        default=None,
        description="Named sample testbed: 'secure' or 'insecure'.",
    )
    target_path: Optional[str] = Field(
        default=None,
        description="Path to a Terraform file or directory relative to project root.",
    )
    custom_context: Optional[dict[str, Any]] = Field(
        default=None,
        description="Optional runtime dictionary overriding context attributes.",
    )
    context_override: Optional[dict[str, Any]] = Field(
        default=None,
        description="Optional runtime dictionary overriding environment, classification, criticality, etc.",
    )


class ScanDetailResponse(BaseModel):
    scan_id: str
    target_path: str
    status: str
    summary: ScanSummaryResponse
    findings: list[PrioritizedFindingItem]
    created_at: str


class ScanFindingsResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    scan_id: str
    target_path: str
    status: str
    total_findings: int
    findings: list[PrioritizedFindingItem]
    created_at: str


class ScanListItemResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    scan_id: str
    target_path: str
    status: str
    total_resources: int = 0
    passed_count: int = 0
    failed_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    scan_duration_seconds: Optional[float] = None
    created_at: str


ScanListItem = ScanListItemResponse


class HealthComponent(BaseModel):
    status: str
    details: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    project: str
    version: str
    database: str
    scanner: HealthComponent
    model: HealthComponent


class ModelInfoResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    model_name: str
    model_version: str
    algorithm: str
    is_model_available: bool
    label_mapping: dict[str, Any] = Field(default_factory=dict)
    feature_names: list[str] = Field(default_factory=list)
    feature_importances: dict[str, float] = Field(default_factory=dict)
    hyperparameters: dict[str, Any] = Field(default_factory=dict)
    training_metrics: dict[str, Any] = Field(default_factory=dict)


class EvaluationResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    evaluation_version: str
    evaluated_at: Optional[str] = None
    comparison_models: list[str] = Field(default_factory=list)
    ranking_metrics: dict[str, Any] = Field(default_factory=dict)
    classification_metrics: dict[str, Any] = Field(default_factory=dict)
    research_summary: Optional[str] = None


class SimulationRequest(BaseModel):
    finding_id: Optional[str] = None
    finding_data: Optional[dict[str, Any]] = None
    context_override: dict[str, Any]


class SimulationResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    check_id: Optional[str] = None
    resource_id: Optional[str] = None
    original_tier: str
    original_score: float
    simulated_tier: str
    simulated_score: float
    score_delta: float = 0.0
    tier_delta: Optional[int] = 0
    tier_changed: bool = False
    explanation: str
    simulated_probabilities: dict[str, float] = Field(default_factory=dict)
    supporting_factors: list[dict[str, Any]] = Field(default_factory=list)
