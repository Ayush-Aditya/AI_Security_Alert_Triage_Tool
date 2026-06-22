from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import UUID
from app.db.session import get_db
from app.models.orm import AlertCluster
from app.models.schemas import ClusterOut, ClusterDetailOut

router = APIRouter(prefix="/api/v1/clusters", tags=["clusters"])


@router.get("")
async def list_clusters(
    owasp_category: str = Query(None),
    limit: int = Query(100, le=500),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db),
):
    filters = []
    if owasp_category:
        filters.append(AlertCluster.owasp_category == owasp_category)

    count_stmt = select(func.count(AlertCluster.id))
    for f in filters:
        count_stmt = count_stmt.where(f)
    total = (await db.execute(count_stmt)).scalar() or 0

    stmt = select(AlertCluster).order_by(AlertCluster.created_at.desc())
    for f in filters:
        stmt = stmt.where(f)
    stmt = stmt.offset(offset).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "next_offset": offset + limit if offset + limit < total else None,
        "items": [ClusterOut.model_validate(r) for r in rows],
    }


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
