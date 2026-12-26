# Dependency & Environment Plan

**Project**: AI-Based Risk Prioritization of Terraform Security Misconfigurations Using Checkov  
**Target Environment**: 100% Local (Windows / Linux / macOS)  
**Cloud Dependency**: None (No AWS/GCP/Azure accounts or keys required)

---

## 1. System Requirements & Baseline

Before installing project components, verify the core system prerequisites:

| Tool | Recommended Version | Detected Environment | Notes |
| :--- | :--- | :--- | :--- |
| **Python** | 3.10 to 3.12+ | Python 3.14.0 | Runtime for API, Feature Extractor, ML, and Scanner wrapper |
| **Node.js** | 18.x or 20.x+ | Node v22.21.1 | Runtime for Vite + React frontend |
| **npm** | 9.x or 10.x+ | npm 10.9.4 | Package manager for frontend dependencies |
| **Terraform CLI** | 1.5+ *(Optional)* | Not installed globally | Optional for local syntax validation (`terraform fmt/validate`). **Never** used to apply infrastructure. |
| **Checkov** | 3.x+ | To be installed via venv | Installed inside Python virtual environment for static IaC policy checks |

---

## 2. Backend Dependencies (Python)

All backend dependencies are defined in `backend/requirements.txt`.

### Category Breakdown

#### A. Web API & Application Framework
- `fastapi>=0.110.0`: Modern, high-performance async web framework for building APIs.
- `uvicorn[standard]>=0.28.0`: Lightning-fast ASGI web server implementation.
- `pydantic>=2.6.0`: Data validation and settings management using Python type annotations.
- `pydantic-settings>=2.2.0`: Hierarchical configuration management.
- `python-multipart>=0.0.9`: Required for handling multipart form and file uploads in FastAPI.

#### B. Static Analysis & Security Scanning
- `checkov>=3.2.0`: Policy-as-code static analysis engine for Terraform files. Operates strictly in offline mode (`--soft-fail --framework terraform`).

#### C. Machine Learning & Data Processing
- `xgboost>=2.0.0`: Optimized gradient boosting library used for supervised risk ranking and classification.
- `scikit-learn>=1.4.0`: Utilities for train/test splits, cross-validation, feature encoding, and evaluation metrics (ROC-AUC, Precision, Recall, F1).
- `pandas>=2.2.0`: Data structures and manipulation tool for feature matrices.
- `numpy>=1.26.0`: Numerical operations and vector processing.
- `joblib>=1.3.2`: Lightweight serialization for trained models and preprocessors.

#### D. Database & Persistence
- `sqlalchemy>=2.0.28`: Modern Python SQL toolkit and Object Relational Mapper.
- `aiosqlite>=0.20.0`: Async driver for SQLite database operations.

#### E. Testing & Quality Assurance
- `pytest>=8.1.0`: Testing framework for Python.
- `pytest-asyncio>=0.23.0`: Async testing support for FastAPI endpoints.
- `httpx>=0.27.0`: Async HTTP client for integration test calls against FastAPI.

---

## 3. Frontend Dependencies (React + Vite)

Frontend dependencies will be configured in `frontend/package.json` during the frontend phase.

### Core Dependencies
- `react` (`^18.3.0` or `^19.0.0`): User interface library.
- `react-dom`: DOM bindings for React.
- `chart.js` (`^4.4.0`): Flexible JavaScript charting library for security analytics.
- `react-chartjs-2` (`^5.2.0`): React wrapper for Chart.js components.
- `axios` (`^1.6.0`): Promise-based HTTP client for consuming the FastAPI endpoints.
- `lucide-react` (`^0.350.0`): Lightweight, clean icons for vulnerability indicators, statuses, and navigation.

### Dev Dependencies
- `vite` (`^5.2.0`): High-speed frontend build tool and development server.
- `@vitejs/plugin-react`: Vite official plugin for React support with Fast Refresh.
- `tailwindcss` (`^3.4.0`), `postcss`, `autoprefixer`: Utility-first CSS framework for clean DevSecOps UI design.

---

## 4. Setup & Installation Strategy

### Step 1: Python Virtual Environment Setup
To prevent conflicts with global Python packages, all backend packages must be isolated inside a dedicated virtual environment:

```powershell
# Navigate to backend directory
cd backend

# Create virtual environment
python -m venv venv

# Activate virtual environment (Windows PowerShell)
.\venv\Scripts\Activate.ps1

# Upgrade pip
python -m pip install --upgrade pip

# Install requirements
pip install -r requirements.txt
```

### Step 2: Frontend Setup
```powershell
# Navigate to frontend directory
cd frontend

# Install npm packages
npm install
```

---

## 5. Security & Isolation Safeguards

1. **Air-Gapped / Offline Checkov Execution**:
   - Checkov will be invoked using flags `--skip-download` and `--soft-fail` so it evaluates only local files without communicating with external registries.
2. **Local SQLite Storage**:
   - SQLite files will reside strictly in `backend/data/iac_prioritizer.db` and are excluded from git tracking.
3. **Model Artifacts**:
   - Trained model weights are stored in `backend/models/prioritization_xgb.json` or `.joblib` and versioned locally.
