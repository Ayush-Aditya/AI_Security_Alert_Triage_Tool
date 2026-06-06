import logging
import numpy as np
from sklearn.cluster import AgglomerativeClustering
from sklearn.metrics import silhouette_score
from app.config import get_settings

logger = logging.getLogger(__name__)


def cluster_embeddings(
    embeddings: np.ndarray,
    distance_threshold: float = None,
) -> tuple[np.ndarray, int]:
    if distance_threshold is None:
        distance_threshold = get_settings().cluster_distance_threshold

    if len(embeddings) < 2:
        return np.array([0] * len(embeddings)), 1

    clustering = AgglomerativeClustering(
        n_clusters=None,
        distance_threshold=distance_threshold,
        metric="cosine",
        linkage="average",
    )
    labels = clustering.fit_predict(embeddings)
    n_clusters = len(set(labels))

    if n_clusters > 1 and len(embeddings) > n_clusters:
        score = silhouette_score(embeddings, labels, metric="cosine")
        logger.info(
            "clustered %d items into %d groups (silhouette=%.3f)",
            len(embeddings), n_clusters, score
        )
    else:
        logger.info("clustered %d items into %d groups", len(embeddings), n_clusters)

    return labels, n_clusters


def find_centroid_indices(embeddings: np.ndarray, labels: np.ndarray) -> dict[int, int]:
    centroids = {}
    unique_labels = set(labels)

    for label in unique_labels:
        mask = labels == label
        cluster_vecs = embeddings[mask]
        cluster_indices = np.where(mask)[0]

        centroid = cluster_vecs.mean(axis=0)
        centroid = centroid / (np.linalg.norm(centroid) + 1e-9)

        similarities = cluster_vecs @ centroid
        best_local = np.argmax(similarities)
        centroids[label] = int(cluster_indices[best_local])

    return centroids


def tune_threshold(
    embeddings: np.ndarray,
    candidates: list[float] = None,
) -> tuple[float, float]:
    if candidates is None:
        candidates = [round(0.2 + i * 0.05, 2) for i in range(9)]

    best_threshold = candidates[0]
    best_score = -1.0

    for t in candidates:
        labels, n = cluster_embeddings(embeddings, distance_threshold=t)
        if n < 2 or n >= len(embeddings):
            continue
        score = silhouette_score(embeddings, labels, metric="cosine")
        if score > best_score:
            best_score = score
            best_threshold = t

    logger.info("best threshold=%.2f (silhouette=%.3f)", best_threshold, best_score)
    return best_threshold, best_score
