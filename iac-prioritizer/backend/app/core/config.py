"""
Application Configuration and Environment Settings.
"""

from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent.parent
APP_DIR = BASE_DIR / "app"
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
SAMPLES_DIR = BASE_DIR.parent / "terraform_samples"
RESULTS_DIR = BASE_DIR.parent / "results"
RESEARCH_DATA_DIR = BASE_DIR.parent / "research_data"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="IAC_", case_sensitive=False)

    PROJECT_NAME: str = "AI-Based IaC Security Risk Prioritizer"
    VERSION: str = "1.0.0"
    API_V1_PREFIX: str = "/api/v1"

    # Paths
    BASE_DIR: Path = BASE_DIR
    DATA_DIR: Path = DATA_DIR
    MODELS_DIR: Path = MODELS_DIR
    SAMPLES_DIR: Path = SAMPLES_DIR
    RESULTS_DIR: Path = RESULTS_DIR
    RESEARCH_DATA_DIR: Path = RESEARCH_DATA_DIR

    # SQLite Database Configuration
    DATABASE_URL: str = f"sqlite+aiosqlite:///{DATA_DIR / 'iac_prioritizer.db'}"

    # Default Context File
    DEFAULT_CONTEXT_FILE: Path = DATA_DIR / "context.example.json"

    # CORS Configuration
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    # Scanner Settings
    SCAN_TIMEOUT_SECONDS: int = 120


settings = Settings()
