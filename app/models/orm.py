import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Text, Float, Integer, Boolean,
    DateTime, ForeignKey, JSON, Index
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from app.db.session import Base


def _utcnow():
    return datetime.now(timezone.utc)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    raw_text = Column(Text, nullable=False)
    source = Column(String(128), nullable=True)
    severity = Column(String(16), nullable=False, default="medium")
    owasp_category = Column(String(64), nullable=True)
    is_false_positive = Column(Boolean, default=False)
    confidence_score = Column(Float, nullable=True)
    cluster_id = Column(UUID(as_uuid=True), ForeignKey("alert_clusters.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)

    cluster = relationship("AlertCluster", back_populates="alerts")

    __table_args__ = (
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_owasp", "owasp_category"),
        Index("ix_alerts_cluster", "cluster_id"),
    )


class AlertCluster(Base):
    __tablename__ = "alert_clusters"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    label = Column(String(256), nullable=False)
    centroid_text = Column(Text, nullable=True)
    alert_count = Column(Integer, default=0)
    owasp_category = Column(String(64), nullable=True)
    avg_severity_score = Column(Float, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    alerts = relationship("Alert", back_populates="cluster", lazy="selectin")

    __table_args__ = (
        Index("ix_clusters_owasp", "owasp_category"),
    )


class RemediationPlaybook(Base):
    __tablename__ = "remediation_playbooks"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owasp_category = Column(String(64), unique=True, nullable=False)
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    steps = Column(JSON, nullable=False)
    references = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class TriageRun(Base):
    __tablename__ = "triage_runs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    total_ingested = Column(Integer, nullable=False)
    clusters_formed = Column(Integer, nullable=False)
    duplicates_suppressed = Column(Integer, default=0)
    false_positives_detected = Column(Integer, default=0)
    run_duration_ms = Column(Float, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)
