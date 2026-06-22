"""
Re-runs the clustering pipeline on existing alert data.
Useful for tuning the distance threshold without re-ingesting alerts.

Usage:
    python scripts/retrain.py --threshold 0.35
    python scripts/retrain.py --auto-tune
"""
import argparse
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from app.config import get_settings
from app.models.orm import Alert, AlertCluster
from app.engine.embedder import encode_texts
from app.engine.clustering import cluster_embeddings, find_centroid_indices, tune_threshold
from app.engine.classifier import classify_owasp_batch, SEVERITY_SCORES
from app.db.session import Base
import numpy as np


def main():
    parser = argparse.ArgumentParser(description="Re-cluster existing alerts")
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--auto-tune", action="store_true")
    args = parser.parse_args()

    settings = get_settings()
    engine = create_engine(settings.sync_database_url)

    with Session(engine) as session:
        alerts = session.execute(select(Alert)).scalars().all()
        if not alerts:
            print("no alerts in database")
            return

        texts = [a.raw_text for a in alerts]
        print(f"loaded {len(texts)} alerts")

        embeddings = encode_texts(texts)

        if args.auto_tune:
            threshold, score = tune_threshold(embeddings)
            print(f"auto-tuned threshold: {threshold} (silhouette: {score:.3f})")
        else:
            threshold = args.threshold or settings.cluster_distance_threshold

        labels, n_clusters = cluster_embeddings(embeddings, distance_threshold=threshold)
        centroids = find_centroid_indices(embeddings, labels)
        owasp_results = classify_owasp_batch(embeddings)

        # Detach alerts from existing clusters before deletion. The
        # alerts.cluster_id FK has no ON DELETE rule, so deleting clusters
        # while alerts still reference them raises a foreign-key violation.
        for alert in alerts:
            alert.cluster_id = None
        session.flush()

        session.query(AlertCluster).delete()
        session.flush()

        cluster_map = {}
        for label_val in set(labels):
            mask = labels == label_val
            member_indices = np.where(mask)[0]
            centroid_idx = centroids[label_val]

            owasp_cats = [owasp_results[i][0] for i in member_indices]
            dominant = max(set(owasp_cats), key=owasp_cats.count)

            cluster_sevs = [alerts[i].severity for i in member_indices]
            avg_sev = np.mean([SEVERITY_SCORES.get(s, 3.0) for s in cluster_sevs])

            cluster_obj = AlertCluster(
                label=f"cluster-{label_val}",
                centroid_text=texts[centroid_idx],
                alert_count=int(mask.sum()),
                owasp_category=dominant,
                avg_severity_score=round(float(avg_sev), 2),
            )
            session.add(cluster_obj)
            session.flush()
            cluster_map[label_val] = cluster_obj

        for i, alert in enumerate(alerts):
            alert.cluster_id = cluster_map[labels[i]].id

        session.commit()
        print(f"re-clustered into {n_clusters} groups (threshold={threshold})")


if __name__ == "__main__":
    main()
