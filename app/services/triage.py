import logging
import time
import numpy as np
from sqlalchemy.ext.asyncio import AsyncSession
from app.engine.embedder import encode_texts
from app.engine.clustering import cluster_embeddings, find_centroid_indices
from app.engine.classifier import (
    classify_severity, classify_owasp_batch, SEVERITY_SCORES,
)
from app.models.orm import Alert, AlertCluster, TriageRun

logger = logging.getLogger(__name__)


async def run_triage_pipeline(
    raw_alerts: list[dict],
    session: AsyncSession,
    distance_threshold: float = None,
) -> dict:
    t0 = time.perf_counter()

    texts = [a["raw_text"] for a in raw_alerts]
    sources = [a.get("source") for a in raw_alerts]

    severities = []
    confidence_scores = []
    for t in texts:
        sev, conf = classify_severity(t)
        severities.append(sev)
        confidence_scores.append(conf)

    embeddings = encode_texts(texts)

    kwargs = {}
    if distance_threshold is not None:
        kwargs["distance_threshold"] = distance_threshold
    labels, n_clusters = cluster_embeddings(embeddings, **kwargs)

    owasp_results = classify_owasp_batch(embeddings)
    centroid_map = find_centroid_indices(embeddings, labels)

    cluster_objects = {}
    for label_val in set(labels):
        mask = labels == label_val
        member_indices = np.where(mask)[0]
        centroid_idx = centroid_map[label_val]

        cluster_severities = [severities[i] for i in member_indices]
        avg_sev = np.mean([SEVERITY_SCORES.get(s, 3.0) for s in cluster_severities])

        owasp_cats = [owasp_results[i][0] for i in member_indices]
        dominant_owasp = max(set(owasp_cats), key=owasp_cats.count)

        cluster_obj = AlertCluster(
            label=f"cluster-{label_val}",
            centroid_text=texts[centroid_idx],
            alert_count=int(mask.sum()),
            owasp_category=dominant_owasp,
            avg_severity_score=round(float(avg_sev), 2),
        )
        session.add(cluster_obj)
        cluster_objects[label_val] = cluster_obj

    await session.flush()

    alert_records = []
    for i, text in enumerate(texts):
        sev_override = raw_alerts[i].get("severity")
        alert = Alert(
            raw_text=text,
            source=sources[i],
            severity=sev_override if sev_override else severities[i],
            owasp_category=owasp_results[i][0],
            confidence_score=owasp_results[i][1],
            cluster_id=cluster_objects[labels[i]].id,
        )
        session.add(alert)
        alert_records.append(alert)

    elapsed = (time.perf_counter() - t0) * 1000
    duplicates_suppressed = len(texts) - n_clusters

    run = TriageRun(
        total_ingested=len(texts),
        clusters_formed=n_clusters,
        duplicates_suppressed=duplicates_suppressed,
        run_duration_ms=round(elapsed, 1),
    )
    session.add(run)
    await session.flush()

    logger.info(
        "triage complete: %d alerts -> %d clusters in %.1fms",
        len(texts), n_clusters, elapsed,
    )

    cluster_data = []
    for label_val, cobj in cluster_objects.items():
        cluster_data.append({
            "id": cobj.id,
            "label": cobj.label,
            "centroid_text": cobj.centroid_text,
            "alert_count": cobj.alert_count,
            "owasp_category": cobj.owasp_category,
            "avg_severity_score": cobj.avg_severity_score,
            "created_at": cobj.created_at,
        })

    return {
        "run_id": run.id,
        "total_ingested": run.total_ingested,
        "clusters_formed": run.clusters_formed,
        "duplicates_suppressed": run.duplicates_suppressed,
        "false_positives_detected": 0,
        "run_duration_ms": run.run_duration_ms,
        "clusters": cluster_data,
    }
