"""initial schema

Revision ID: 001
Revises:
Create Date: 2025-01-15 10:00:00.000000
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "alert_clusters",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("label", sa.String(256), nullable=False),
        sa.Column("centroid_text", sa.Text, nullable=True),
        sa.Column("alert_count", sa.Integer, default=0),
        sa.Column("owasp_category", sa.String(64), nullable=True),
        sa.Column("avg_severity_score", sa.Float, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_clusters_owasp", "alert_clusters", ["owasp_category"])

    op.create_table(
        "alerts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("raw_text", sa.Text, nullable=False),
        sa.Column("source", sa.String(128), nullable=True),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("owasp_category", sa.String(64), nullable=True),
        sa.Column("is_false_positive", sa.Boolean, server_default=sa.text("false")),
        sa.Column("confidence_score", sa.Float, nullable=True),
        sa.Column("cluster_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("alert_clusters.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_alerts_severity", "alerts", ["severity"])
    op.create_index("ix_alerts_owasp", "alerts", ["owasp_category"])
    op.create_index("ix_alerts_cluster", "alerts", ["cluster_id"])

    op.create_table(
        "remediation_playbooks",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("owasp_category", sa.String(64), unique=True, nullable=False),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("description", sa.Text, nullable=False),
        sa.Column("steps", postgresql.JSON, nullable=False),
        sa.Column("references", postgresql.JSON, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    op.create_table(
        "triage_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("total_ingested", sa.Integer, nullable=False),
        sa.Column("clusters_formed", sa.Integer, nullable=False),
        sa.Column("duplicates_suppressed", sa.Integer, default=0),
        sa.Column("false_positives_detected", sa.Integer, default=0),
        sa.Column("run_duration_ms", sa.Float, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )


def downgrade():
    op.drop_table("triage_runs")
    op.drop_table("remediation_playbooks")
    op.drop_table("alerts")
    op.drop_table("alert_clusters")
