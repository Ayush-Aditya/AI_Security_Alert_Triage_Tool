from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import UUID
from app.db.session import get_db
from app.models.orm import AlertCluster
from app.models.schemas import ClusterOut, ClusterDetailOut

router = APIRouter(prefix="/api/v1/clusters", tags=["clusters"])


@router.get("", response_model=list[ClusterOut])
async def list_clusters(
    owasp_category: str = Query(None),
    limit: int = Query(100, le=500),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(AlertCluster).order_by(AlertCluster.created_at.desc())
    if owasp_category:
        stmt = stmt.where(AlertCluster.owasp_category == owasp_category)
    stmt = stmt.offset(offset).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return rows


@router.get("/{cluster_id}", response_model=ClusterDetailOut)
async def get_cluster(
    cluster_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(AlertCluster).where(AlertCluster.id == cluster_id)
    cluster = (await db.execute(stmt)).scalar_one_or_none()
    if cluster is None:
        raise HTTPException(status_code=404, detail="cluster not found")
    return cluster
