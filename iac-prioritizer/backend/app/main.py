"""
Main FastAPI Application Entrypoint.

Configures CORS, lifespan database initialization, and REST endpoints.
"""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.endpoints import router as api_v1_router
from app.core.config import settings
from app.db.database import init_db

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager initializing SQLite database schema on startup."""
    logger.info("Initializing database schema...")
    await init_db()
    logger.info("Database schema initialized successfully.")
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description=(
        "Research REST API for AI-Based Risk Prioritization of Terraform Security "
        "Misconfigurations using Checkov and XGBoost."
    ),
    lifespan=lifespan,
)

# Configure CORS for local development and React/Vite dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API Router directly at root for standard endpoint access:
# /health, /scan, /findings/{scan_id}, /scans, /model/info, /evaluation
app.include_router(api_v1_router)

# Also register with /api/v1 prefix for versioned client compatibility
app.include_router(api_v1_router, prefix=settings.API_V1_PREFIX)


@app.get("/", tags=["System"])
async def root():
    """Root metadata and API documentation pointer."""
    return {
        "project": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "docs_url": "/docs",
        "api_v1_prefix": settings.API_V1_PREFIX,
        "status": "online",
    }
