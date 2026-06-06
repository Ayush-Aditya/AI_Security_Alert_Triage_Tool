from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime
from uuid import UUID


class AlertIn(BaseModel):
    raw_text: str
    source: Optional[str] = None
    severity: Optional[str] = None


class AlertBatchIn(BaseModel):
    alerts: list[AlertIn]


class AlertOut(BaseModel):
    id: UUID
    raw_text: str
    source: Optional[str]
    severity: str
    owasp_category: Optional[str]
    is_false_positive: bool
    confidence_score: Optional[float]
    cluster_id: Optional[UUID]
    created_at: datetime

    model_config = {"from_attributes": True}


class ClusterOut(BaseModel):
    id: UUID
    label: str
    centroid_text: Optional[str]
    alert_count: int
    owasp_category: Optional[str]
    avg_severity_score: Optional[float]
    created_at: datetime

    model_config = {"from_attributes": True}


class ClusterDetailOut(ClusterOut):
    alerts: list[AlertOut] = []


class PlaybookOut(BaseModel):
    id: UUID
    owasp_category: str
    title: str
    description: str
    steps: list[str]
    references: Optional[list[str]]
    created_at: datetime

    model_config = {"from_attributes": True}


class TriageResultOut(BaseModel):
    run_id: UUID
    total_ingested: int
    clusters_formed: int
    duplicates_suppressed: int
    false_positives_detected: int
    run_duration_ms: float
    clusters: list[ClusterOut]


class SeverityBucket(BaseModel):
    category: str
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class MetricsDashboard(BaseModel):
    total_alerts: int
    total_clusters: int
    reduction_ratio: float
    false_positive_rate: float
    severity_distribution: list[SeverityBucket]
    recent_runs: list[dict]


class FalsePositiveRate(BaseModel):
    current_rate: float
    total_alerts: int
    flagged_fp: int
    historical: list[dict] = Field(default_factory=list)
