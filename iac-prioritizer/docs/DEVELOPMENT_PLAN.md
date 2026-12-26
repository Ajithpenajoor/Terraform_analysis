# Comprehensive Development Plan

**Project**: AI-Based Risk Prioritization of Terraform Security Misconfigurations Using Checkov  
**Document Version**: 1.0.0  
**Status**: Phase 1 Active

---

## 1. Project Overview & Architectural Vision

The core mission of this project is to bridge the gap between **raw static analysis findings** (Checkov) and **actionable risk intelligence** in Infrastructure as Code (IaC). 

Standard static analysis rules flag misconfigurations using generic severity assignments (LOW, MEDIUM, HIGH, CRITICAL). However, in realistic enterprise environments, the actual operational risk of a misconfiguration is a function of:
1. **Intrinsic Vulnerability Severity**: What does the misconfiguration allow an attacker to do?
2. **Environmental Context**: Is this in a sandbox, staging, or production environment?
3. **Network Exposure**: Is the resource directly exposed to the public internet (0.0.0.0/0) or isolated within a private subnet?
4. **Data Sensitivity**: Does the resource house PII/PCI/secret data or ephemeral cache files?
5. **Blast Radius & Topology**: How many downstream services, identity permissions, or storage buckets depend on this component?

This research project develops a machine-learning-driven prioritization model (XGBoost) that digests Checkov scan results and synthesized environmental metadata to generate a calibrated **Dynamic Risk Score (0.0 - 100.0)** and **Priority Ranking**.

```mermaid
flowchart TD
    subgraph IaC_Layer["1. Terraform IaC Testbed"]
        TFS[Secure Terraform Samples]
        TFI[Insecure Terraform Samples]
    end

    subgraph Scanner_Layer["2. Static Analysis Engine"]
        CHK[Checkov CLI / Library Wrapper]
        PARSER[JSON Result Normalizer]
    end

    subgraph Feature_Layer["3. Feature Extraction & Context"]
        FEAT[IaC Attribute Extractor]
        CTX[Simulated Context Generator]
        MERGE[Unified Feature Vector]
    end

    subgraph ML_Layer["4. Machine Learning Engine"]
        XGB[Trained XGBoost Classifier/Regressor]
        EXP[SHAP / Feature Importance Explainer]
    end

    subgraph Service_Layer["5. Backend & Storage"]
        API[FastAPI Service Layer]
        SQL[SQLite Scan & Finding Database]
    end

    subgraph UI_Layer["6. Frontend Dashboard"]
        VITE[React + Vite UI]
        CHARTS[Chart.js Visualizations]
    end

    TFS --> CHK
    TFI --> CHK
    CHK --> PARSER
    PARSER --> FEAT
    CTX --> MERGE
    FEAT --> MERGE
    MERGE --> XGB
    XGB --> EXP
    XGB --> API
    EXP --> API
    API <--> SQL
    API <--> VITE
    VITE --> CHARTS
```

---

## 2. Phased Roadmap

### Phase 1: Environment Setup, Scaffolding, & Dependency Baseline *(Current Phase)*
- [x] Create standardized project directory structure (`terraform_samples`, `backend`, `frontend`, `results`, `docs`).
- [x] Configure `.gitignore` for Python, Node, Terraform, SQLite, and ML artifacts.
- [x] Formulate architecture roadmap (`DEVELOPMENT_PLAN.md`).
- [x] Formulate dependency specification and local execution plan (`DEPENDENCY_PLAN.md`).
- [x] Outline project `README.md` and repository guidelines.
- [x] Enforce safety constraints: Strictly local, no cloud credentials, no `terraform apply`.

---

### Phase 2: Terraform IaC Testbed Design
**Goal**: Create a diverse suite of Terraform files representing common cloud components (AWS resources modeled statically), split cleanly into compliant/hardened configurations and vulnerable configurations.

- **Target Resource Types**:
  - **Storage**: AWS S3 (public read/write, missing server-side encryption, versioning disabled, public bucket policies).
  - **Networking**: AWS VPC & Security Groups (inbound `0.0.0.0/0` on SSH port 22, RDP port 3389, unstrict egress, open HTTP/HTTPS).
  - **Identity & Access Management (IAM)**: Overly permissive `Action: "*"`, `Resource: "*"`, missing MFA requirement.
  - **Databases**: AWS RDS (publicly accessible database instance, missing storage encryption, unencrypted automated backups).
- **Directory Structure**:
  - `terraform_samples/secure/`: Baseline best-practice configurations passing Checkov checks.
  - `terraform_samples/insecure/`: Controlled misconfigurations triggering specific Checkov policies (e.g., `CKV_AWS_18`, `CKV_AWS_20`, `CKV_AWS_24`, `CKV_AWS_26`, `CKV_AWS_107`, `CKV_AWS_130`).
- **Safety Guarantee**: Files are used solely for static code scanning. No credentials will ever be supplied or needed.

---

### Phase 3: Checkov Static Scanner Integration & Parser Module
**Goal**: Build a Python module that encapsulates running Checkov in a sandboxed, automated manner and parses the raw JSON output into clean, typed Python objects.

- **Component**: `backend/app/scanner/`
  - `runner.py`: Subprocess execution wrapper for `checkov --framework terraform -d <dir> --output json --soft-fail`.
  - `parser.py`: Robust JSON parser to normalize finding objects across Checkov versions.
  - `models.py`: Pydantic models for raw findings (`check_id`, `check_name`, `severity`, `resource_id`, `file_path`, `guideline`, `code_block`).
- **Error Handling**: Graceful fallback if Checkov is not found, invalid JSON output handling, execution timeouts, non-zero exit code management.

---

### Phase 4: Security Feature Extraction & Context Synthesis
**Goal**: Convert raw static findings into a structured feature vector, combining real Checkov attributes with simulated organizational context.

- **Component**: `backend/app/features/`
  - **Static Attributes (Extracted from Checkov / Terraform)**:
    - Base Checkov severity (encoded numeric 1-4: LOW=1, MED=2, HIGH=3, CRITICAL=4).
    - Resource type category (Storage, Compute, Network, Identity, Database).
    - Lines of code in the offending block.
    - Number of co-located misconfigurations in the same resource block.
  - **Simulated Context Parameters (Configurable / Synthesized)**:
    - `environment`: Production (3), Staging (2), Development (1), Sandbox (0).
    - `internet_facing`: Boolean flag (1=True, 0=False).
    - `data_classification`: Confidential / PII (4), Restricted (3), Internal (2), Public (1).
    - `blast_radius_score`: Estimated topological impact score (1 to 5 scale).
    - `has_compliance_tag`: Boolean flag indicating regulatory governance (HIPAA, PCI-DSS).
- **Module Separation**:
  - Real findings are strictly immutable.
  - Context generation is parameterized so users can evaluate "what-if" scenarios (e.g., "What is the priority if this S3 bucket moves to Production?").

---

### Phase 5: Machine Learning Dataset & XGBoost Model
**Goal**: Design, train, and validate a supervised XGBoost model that predicts prioritized risk scores based on engineered features.

- **Component**: `backend/app/ml/`
  - **Dataset Generation (`data_generator.py`)**:
    - Synthesize diverse permutations of Checkov findings across environmental contexts.
    - Ground-truth risk formula based on cybersecurity risk frameworks (e.g., CVSS v3.1 vector concepts: Risk = Threat × Vulnerability × Impact, tempered by environmental modifiers).
  - **Model Training & Tuning (`train.py`)**:
    - Algorithm: `XGBClassifier` for discrete risk tier classification (Critical, High, Medium, Low) and `XGBRegressor` for continuous risk priority index (0 to 100).
    - Stratified K-Fold cross-validation, hyperparameter tuning (`max_depth`, `learning_rate`, `n_estimators`, `subsample`).
  - **Evaluation & Explainability (`evaluate.py`, `explain.py`)**:
    - Metrics: Accuracy, Precision, Recall, F1-Score, ROC-AUC, Mean Absolute Error (MAE).
    - Feature Importance: Gain, Weight, and SHAP-inspired feature attribution values so practitioners understand *why* an issue was prioritized.

---

### Phase 6: FastAPI REST Backend Architecture
**Goal**: Provide an asynchronous, production-grade REST API to trigger scans, prioritize findings, retrieve scan history, and expose model metrics.

- **Component**: `backend/app/`
  - `api/v1/endpoints/`:
    - `POST /api/v1/scan`: Upload or select a Terraform directory, invoke Checkov, extract features, score findings with XGBoost, save to SQLite.
    - `GET /api/v1/scans`: Retrieve historical scan summaries.
    - `GET /api/v1/scans/{scan_id}`: Retrieve full scan details with prioritized findings and explainability metadata.
    - `POST /api/v1/simulate`: Run "what-if" context adjustments on existing findings.
    - `GET /api/v1/model/metrics`: Model performance metrics, feature importances, and training statistics.
  - `db/`:
    - SQLite database with SQLAlchemy ORM models (`ScanRun`, `Finding`, `ContextMetadata`).
    - Async session management with `aiosqlite`.

---

### Phase 7: React + Vite Frontend Dashboard & Chart.js Visualizations
**Goal**: Deliver a modern, intuitive single-page application (SPA) for security engineers and DevOps teams.

- **Component**: `frontend/`
  - **Views**:
    - **Dashboard View**: High-level risk trends, total findings, critical vulnerability counts, risk heatmaps.
    - **Scan Submission View**: Select sample suites (`secure`, `insecure`, or custom paths) and configure contextual assumptions.
    - **Prioritized Findings Table**:
      - Sortable by AI Risk Score vs Checkov Default Severity.
      - Clear visual badges distinguishing real SAST findings from simulated context.
      - Expandable rows showing remediation guidance, code snippets, and feature contribution bars.
    - **Analytics View**: Chart.js graphs displaying:
      - Severity vs. AI Risk distribution (revealing which Low-severity issues were upgraded due to context).
      - Resource-type breakdown.
      - Feature importance weights.

---

### Phase 8: Testing, Verification, & Research Documentation
**Goal**: Verify all system components and document research conclusions.

- **Testing Suite**:
  - `backend/tests/test_scanner.py`: Mock and live Checkov execution tests.
  - `backend/tests/test_features.py`: Unit tests verifying feature extraction logic and bounds.
  - `backend/tests/test_ml.py`: Model inference latency and accuracy validation tests.
  - `backend/tests/test_api.py`: FastAPI endpoint tests via `httpx.AsyncClient`.
- **Research Artifacts**:
  - Final report in `results/` evaluating the effectiveness of ML-based prioritization in reducing alert fatigue compared to static baseline severity ranking.

---

## 3. Data Flow & Separation of Concerns

To strictly adhere to Rule 6 (*"Clearly distinguish real Checkov findings from simulated context and AI predictions"*), every finding record in the database and API response will conform to this three-tier payload contract:

```json
{
  "finding_id": "find-001",
  "real_checkov_finding": {
    "check_id": "CKV_AWS_20",
    "check_name": "S3 Bucket has an ACL defined granting public read access",
    "base_severity": "HIGH",
    "resource_id": "aws_s3_bucket.financial_records",
    "file_path": "terraform_samples/insecure/s3_storage.tf",
    "line_range": [12, 28],
    "guideline": "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-general-policies/ensure-s3-bucket-has-no-public-read-access"
  },
  "simulated_context": {
    "environment": "PRODUCTION",
    "is_internet_facing": true,
    "data_classification": "CONFIDENTIAL",
    "blast_radius_score": 4.5,
    "has_compliance_governance": true
  },
  "ai_prediction": {
    "dynamic_risk_score": 94.8,
    "assigned_priority": "CRITICAL",
    "rank_order": 1,
    "top_contributing_factors": [
      {"factor": "data_classification", "impact": "+24.5"},
      {"factor": "is_internet_facing", "impact": "+22.0"},
      {"factor": "environment", "impact": "+18.3"}
    ]
  }
}
```
