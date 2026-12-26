# AI-Based Risk Prioritization of Terraform Security Misconfigurations Using Checkov

An academic and practical research project that leverages Machine Learning (XGBoost) and Static Application Security Testing (Checkov) to analyze, contextualize, and prioritize Infrastructure as Code (IaC) security misconfigurations.

---

## 1. Research Motivation & Problem Statement

Modern cloud engineering relies heavily on Infrastructure as Code (IaC) frameworks like Terraform. While static security analysis tools (such as Checkov, tfsec, and Trivy) are critical for shifting security left, they present notable operational challenges:
- **Alert Fatigue**: A typical scan flags dozens or hundreds of violations with generic severity levels (e.g., Low, Medium, High).
- **Lack of Contextual Awareness**: Traditional SAST engines evaluate isolated configuration blocks without considering structural relationships, network exposure, asset criticality, or deployment environments (e.g., production vs. staging).
- **Flat Prioritization**: A misconfigured S3 bucket in a test environment may receive the same static severity rating as an unencrypted, internet-facing production database.

**Our Objective**: Build a modular, end-to-end framework that couples real Checkov SAST findings with simulated deployment contexts, extracts multidimensional security features, and trains an XGBoost risk-prioritization model. This model outputs an intelligent risk score and ranked action queue for DevSecOps teams.

---

## 2. Core Safety & Architectural Principles

To ensure reproducibility, cost-efficiency, and absolute safety:
1. **100% Local Execution**: The entire pipeline runs locally on your workstation. No AWS credentials, cloud provider access, or paid external APIs are required.
2. **Never Execute `terraform apply`**: Infrastructure files serve exclusively as static AST inputs for static analysis. Terraform code is never planned against live clouds or deployed.
3. **Strict Three-Tier Data Contract**:
   - **Tier 1: Real Checkov Finding**: Authentic static scan output (check ID, title, base severity, file path, line range, guideline).
   - **Tier 2: Simulated Context**: Deployment environment, data classification, business criticality, internet exposure, compliance scope.
   - **Tier 3: AI Prediction**: XGBoost predicted priority tier, uncalibrated relative triage score (0–100), softmax probability distribution, and supporting explainability factors.
4. **Uncalibrated Relative Queue Scoring**: The AI ranking score represents a relative queue triage index, explicitly avoiding false claims of calibrated posterior probability.
5. **Decoupled Modularity**: Scanner, feature extractor, ML model, database/API, and frontend operate as decoupled components.

---

## 3. Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **IaC Testbed** | Terraform (HCL) | Paired secure & insecure cloud configuration samples |
| **Static Scanner** | Checkov 3.3.29 | Static analysis engine producing structured policy findings |
| **Feature Extraction** | Python (Pandas / NumPy) | 16 engineered contextual & structural risk features |
| **Machine Learning** | XGBoost 3.1.1 & Scikit-learn | Supervised risk classifier with StratifiedGroupKFold CV |
| **Backend API** | FastAPI 0.128 & Uvicorn | High-performance asynchronous RESTful service |
| **Database** | SQLite & SQLAlchemy (aiosqlite) | Local persistence for scan runs, findings, and metadata |
| **Frontend UI** | React 18 & Vite 5 | Interactive cybersecurity triage dashboard |
| **Visualizations** | Chart.js 4 & React-Chartjs-2 | Visual risk heatmaps, shift charts, and feature importance |

---

## 4. Repository Structure

```text
iac-prioritizer/
├── terraform_samples/       # Terraform testbeds for static evaluation
│   ├── secure/              # Compliant, hardened IaC samples (S3, IAM, SG, RDS)
│   └── insecure/            # Intentionally vulnerable IaC samples
├── backend/                 # Python backend service
│   ├── app/                 # FastAPI application core
│   │   ├── api/v1/          # Endpoints (/health, /scan, /scans, /simulate, /models/metrics)
│   │   ├── core/            # Config, paths, and settings
│   │   ├── db/              # SQLAlchemy async engine, models, and SQLite database
│   │   ├── scanner.py       # Checkov execution wrapper & JSON normalizer
│   │   ├── context_features.py # 16-dimensional feature extraction engine
│   │   ├── dataset.py       # Synthetic dataset generation with documented shifts
│   │   ├── train_model.py   # Model training with StratifiedGroupKFold CV
│   │   ├── predict.py       # Inference service with triage score calculation
│   │   └── evaluate_model.py# Research evaluation benchmarks (NDCG, P@K, R@K, F1)
│   ├── tests/               # 41 unit and integration tests (100% passing)
│   ├── models/              # Serialized XGBoost model, preprocessor, and metadata
│   ├── data/                # SQLite DB file and synthetic training datasets
│   └── requirements.txt     # Python dependencies
├── frontend/                # React 18 + Vite 5 DevSecOps dashboard
│   ├── src/
│   │   ├── components/      # Header, StatSummary, ScanLauncher, FindingsTable, ResearchCharts, SimulationModal
│   │   ├── services/api.js  # API client interacting with FastAPI
│   │   ├── App.jsx          # Main application coordinating state and tabs
│   │   └── index.css        # Dark-mode cybersecurity UI styling
│   ├── package.json         # Frontend dependencies (React, Vite, Chart.js)
│   └── vite.config.js       # Vite configuration
├── results/                 # Raw Checkov scans, benchmark reports, and metric logs
│   ├── SCAN_EVALUATION.md   # Analysis of static Checkov findings across samples
│   ├── MODEL_EVALUATION.md  # Detailed benchmark report comparing 4 models
│   └── model_evaluation_metrics.json # Machine-readable research metrics
├── docs/                    # Research documentation, architecture, and plans
│   ├── DEVELOPMENT_PLAN.md  # Step-by-step phased roadmap
│   └── DEPENDENCY_PLAN.md   # Dependency specifications
├── README.md                # Project documentation and usage guide
└── .gitignore               # Ignored artifacts, caches, and environments
```

---

## 5. Research Findings & Empirical Evaluation

We benchmarked four distinct prioritization approaches against held-out test scenario groups:
1. **Raw Checkov Base Severity**: Sorting purely by static SAST severity ratings.
2. **Documented Rule-Based Baseline**: Static heuristic elevation/demotion logic.
3. **XGBoost (SAST-Only)**: Machine learning trained without business or environmental context.
4. **Proposed XGBoost (SAST + Context)**: Machine learning integrating static findings with asset posture, network exposure, and business criticality.

### Research Benchmark Summary

| Evaluation Metric | Checkov SAST | Rule Baseline | XGBoost (SAST-Only) | Proposed Model (Contextual) |
| :--- | :---: | :---: | :---: | :---: |
| **NDCG@10** | 0.7547 | 0.9021 | 0.8672 | **1.0000** (+32.5%) |
| **NDCG@50** | 0.7386 | 0.8654 | 0.8329 | **1.0000** (+35.4%) |
| **Precision@10** | 0.5000 | 0.7000 | 0.6000 | **1.0000** (+100%) |
| **Precision@50** | 0.4000 | 0.5600 | 0.5200 | **1.0000** (+150%) |
| **Recall@50** | 0.3448 | 0.4828 | 0.4483 | **0.8621** (+150%) |
| **Macro F1 Score** | 0.3120 | 0.5401 | 0.5401 | **0.8165** (+161%) |

*Key Takeaway: Static SAST tools are blind to operational context. Integrating structural evidence and metadata allows the proposed model to prioritize critical internet-exposed production assets with perfect ranking (NDCG@50 = 1.0) while dampening sandbox alert fatigue.*

---

## 6. Getting Started & Setup Guide

### System Requirements
- **Python**: 3.10+ (tested with Python 3.14.0 on Windows)
- **Node.js**: v18+ (tested with Node v22.21.1) and npm (v10.9.4)
- **Checkov**: v3.3+ (installed locally via pip)

---

### Backend Execution & Testing

```powershell
# Navigate to backend directory
cd iac-prioritizer\backend

# Activate the virtual environment
.\venv\Scripts\Activate.ps1

# Run the complete test suite (54 unit and integration tests across scanner, features, dataset, ML, and API)
.\venv\Scripts\pytest.exe tests\ -v

# Start the FastAPI REST service (port 8000)
.\venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

The interactive OpenAPI documentation will be accessible at: `http://127.0.0.1:8000/docs`

---

### Frontend Execution & Dashboard

```powershell
# Navigate to frontend directory in a separate terminal
cd iac-prioritizer\frontend

# Verify production bundle build
npm run build

# Start local development server (port 5173)
npm run dev
```

Open your browser to: `http://localhost:5173`

---

## 7. REST API Endpoints

All endpoints are mounted directly at root (`/`) as well as under versioned prefix (`/api/v1/`) for backward compatibility:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | System health check probing SQLite DB, Checkov CLI, and ML model status |
| `POST` | `/scan` | Validates target path, executes static Checkov scan, enriches context, and infers AI risk |
| `GET` | `/findings/{scan_id}` | Retrieves prioritized findings adhering strictly to the Three-Tier Contract |
| `GET` | `/scans` | Returns chronological scan execution history from SQLite |
| `GET` | `/model/info` | Returns trained XGBoost model metadata, version, hyperparameters, and feature weights |
| `GET` | `/evaluation` | Returns empirical benchmark metrics (NDCG@K, Precision@K, Recall@K, Macro F1) |
| `POST` | `/simulate` | Interactive "What-If" scenario endpoint for dynamic context shifts |


---

## 8. Safety & Ethical Considerations
- **No Cloud Access Required**: All tests and scans operate strictly on local disk.
- **Never Run `terraform apply`**: All Terraform code is static analysis testbed data only.
- **Explicit Labeling**: Synthetic training data and contextual models are documented with full transparency.
