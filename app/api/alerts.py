from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import UUID
from app.db.session import get_db
from app.models.orm import Alert
from app.models.schemas import AlertOut, AlertBatchIn
from app.services.triage import run_triage_pipeline

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.post("/ingest")
async def ingest_alerts(
    payload: AlertBatchIn,
    db: AsyncSession = Depends(get_db),
):
    if not payload.alerts:
        raise HTTPException(status_code=400, detail="empty alert list")

    raw = [a.model_dump() for a in payload.alerts]
    result = await run_triage_pipeline(raw, db)
    return result


@router.get("", response_model=list[AlertOut])
async def list_alerts(
    severity: str = Query(None),
    owasp_category: str = Query(None),
    cluster_id: UUID = Query(None),
    limit: int = Query(100, le=500),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Alert).order_by(Alert.created_at.desc())

    if severity:
        stmt = stmt.where(Alert.severity == severity.lower())
    if owasp_category:
        stmt = stmt.where(Alert.owasp_category == owasp_category)
    if cluster_id:
        stmt = stmt.where(Alert.cluster_id == cluster_id)

    stmt = stmt.offset(offset).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return rows


@router.patch("/{alert_id}/false-positive")
async def toggle_false_positive(
    alert_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Alert).where(Alert.id == alert_id)
    alert = (await db.execute(stmt)).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="alert not found")

    alert.is_false_positive = not alert.is_false_positive
    await db.flush()
    return {"id": str(alert.id), "is_false_positive": alert.is_false_positive}
