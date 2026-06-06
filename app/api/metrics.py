from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.session import get_db
from app.services.metrics import (
    get_dashboard,
    get_severity_distribution,
    get_false_positive_rate,
)

router = APIRouter(prefix="/api/v1/metrics", tags=["metrics"])


@router.get("/dashboard")
async def dashboard(db: AsyncSession = Depends(get_db)):
    return await get_dashboard(db)


@router.get("/severity-distribution")
async def severity_distribution(db: AsyncSession = Depends(get_db)):
    return await get_severity_distribution(db)


@router.get("/false-positive-rate")
async def false_positive_rate(db: AsyncSession = Depends(get_db)):
    return await get_false_positive_rate(db)
