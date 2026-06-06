import logging
from sqlalchemy import select, func, case
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.orm import Alert, AlertCluster, TriageRun

logger = logging.getLogger(__name__)

ALERT_CATEGORIES = [
    "A01:2021-Broken Access Control",
    "A02:2021-Cryptographic Failures",
    "A03:2021-Injection",
    "A04:2021-Insecure Design",
    "A05:2021-Security Misconfiguration",
    "A06:2021-Vulnerable Components",
    "A07:2021-Auth Failures",
    "A08:2021-Data Integrity Failures",
    "A09:2021-Logging Failures",
    "A10:2021-SSRF",
]


async def get_severity_distribution(session: AsyncSession) -> list[dict]:
    results = []
    for cat in ALERT_CATEGORIES:
        stmt = (
            select(
                func.count(case((Alert.severity == "critical", 1))).label("critical"),
                func.count(case((Alert.severity == "high", 1))).label("high"),
                func.count(case((Alert.severity == "medium", 1))).label("medium"),
                func.count(case((Alert.severity == "low", 1))).label("low"),
                func.count(case((Alert.severity == "info", 1))).label("info"),
            )
            .where(Alert.owasp_category == cat)
        )
        row = (await session.execute(stmt)).one()
        results.append({
            "category": cat,
            "critical": row.critical,
            "high": row.high,
            "medium": row.medium,
            "low": row.low,
            "info": row.info,
        })
    return results


async def get_false_positive_rate(session: AsyncSession) -> dict:
    total = (await session.execute(select(func.count(Alert.id)))).scalar() or 0
    flagged = (await session.execute(
        select(func.count(Alert.id)).where(Alert.is_false_positive.is_(True))
    )).scalar() or 0

    rate = round(flagged / total, 4) if total > 0 else 0.0
    return {
        "current_rate": rate,
        "total_alerts": total,
        "flagged_fp": flagged,
    }


async def get_dashboard(session: AsyncSession) -> dict:
    total_alerts = (await session.execute(select(func.count(Alert.id)))).scalar() or 0
    total_clusters = (await session.execute(select(func.count(AlertCluster.id)))).scalar() or 0

    reduction = round(1 - (total_clusters / total_alerts), 4) if total_alerts > 0 else 0.0
    fp_data = await get_false_positive_rate(session)
    severity_dist = await get_severity_distribution(session)

    runs_stmt = (
        select(TriageRun)
        .order_by(TriageRun.created_at.desc())
        .limit(10)
    )
    runs = (await session.execute(runs_stmt)).scalars().all()
    recent_runs = [
        {
            "id": str(r.id),
            "total_ingested": r.total_ingested,
            "clusters_formed": r.clusters_formed,
            "duplicates_suppressed": r.duplicates_suppressed,
            "run_duration_ms": r.run_duration_ms,
            "created_at": r.created_at.isoformat(),
        }
        for r in runs
    ]

    return {
        "total_alerts": total_alerts,
        "total_clusters": total_clusters,
        "reduction_ratio": reduction,
        "false_positive_rate": fp_data["current_rate"],
        "severity_distribution": severity_dist,
        "recent_runs": recent_runs,
    }
