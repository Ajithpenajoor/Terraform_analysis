"""
SQLAlchemy ORM Models for Scans and Prioritized Findings.
"""

from datetime import datetime, timezone
import uuid
from typing import List, Optional
from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.database import Base


def generate_uuid() -> str:
    return str(uuid.uuid4())


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ScanRecord(Base):
    """Represents a historical Checkov scan run."""
    __tablename__ = "scan_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    target_path: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="COMPLETED")  # COMPLETED, FAILED
    total_resources: Mapped[int] = mapped_column(Integer, default=0)
    passed_count: Mapped[int] = mapped_column(Integer, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    scan_duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now)

    # Relationships
    findings: Mapped[List["FindingRecord"]] = relationship(
        "FindingRecord",
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="desc(FindingRecord.ranking_score)",
    )


class FindingRecord(Base):
    """Represents an individual prioritized misconfiguration finding within a scan."""
    __tablename__ = "finding_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_records.id", ondelete="CASCADE"), nullable=False)
    check_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    line_range_json: Mapped[str] = mapped_column(String(64), default="[]")
    base_severity: Mapped[str] = mapped_column(String(32), default="UNSPECIFIED")
    guideline: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    code_block_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # AI Prioritization Outputs
    predicted_tier: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    ranking_score: Mapped[float] = mapped_column(Float, nullable=False, index=True)  # 0.0 - 100.0
    tier_probabilities_json: Mapped[str] = mapped_column(Text, default="{}")
    supporting_factors_json: Mapped[str] = mapped_column(Text, default="[]")
    context_data_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now)

    # Relationship
    scan: Mapped["ScanRecord"] = relationship("ScanRecord", back_populates="findings")
