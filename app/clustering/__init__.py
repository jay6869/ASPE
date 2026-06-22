"""Module 4 — Semantic Clustering.

Host features -> text paragraph -> sentence-transformer embedding (stored in
pgvector) -> HDBSCAN clustering -> UMAP 2D projection for the scatterplot.
"""
from __future__ import annotations

from typing import Any, Dict, List

import numpy as np

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.db.models import SessionLocal, Batch, Host

settings = get_settings()
_model = None


def _embedder():
    global _model
    if _model is None:
        from sentence_transformers import SentenceTransformer
        _model = SentenceTransformer(settings.embedding_model)
    return _model


def host_to_paragraph(host: Host) -> str:
    """Convert host features into a natural-language paragraph for embedding."""
    parts = [f"Host {host.hostname or host.ip}."]
    if host.open_ports:
        parts.append("Open ports: " + ", ".join(str(p) for p in host.open_ports) + ".")
    if host.technologies:
        parts.append("Technologies: " + ", ".join(host.technologies) + ".")
    if host.http_title:
        parts.append(f"Page title: {host.http_title}.")
    if host.sensitive_paths:
        parts.append("Exposed paths: " + ", ".join(host.sensitive_paths) + ".")
    if host.organization:
        parts.append(f"Organization: {host.organization}.")
    return " ".join(parts)


@celery_app.task(name="cluster_batch_task")
def cluster_batch_task(batch_id: int) -> Dict[str, Any]:
    import hdbscan
    import umap

    session = SessionLocal()
    try:
        batch = session.get(Batch, batch_id)
        if batch:
            batch.status = "clustering"
            session.commit()

        hosts = session.query(Host).filter(Host.batch_id == batch_id).all()
        if not hosts:
            return {"batch_id": batch_id, "clusters": 0}

        paragraphs = [host_to_paragraph(h) for h in hosts]
        embeddings = _embedder().encode(
            paragraphs, normalize_embeddings=True, show_progress_bar=False
        )
        embeddings = np.asarray(embeddings, dtype=float)

        # HDBSCAN clustering (works on the embedding vectors directly).
        if len(hosts) >= 5:
            clusterer = hdbscan.HDBSCAN(
                min_cluster_size=max(3, len(hosts) // 50),
                metric="euclidean",
            )
            labels = clusterer.fit_predict(embeddings)
        else:
            labels = np.zeros(len(hosts), dtype=int)

        # UMAP to 2D for the scatterplot.
        if len(hosts) >= 4:
            reducer = umap.UMAP(
                n_components=2, n_neighbors=min(15, len(hosts) - 1),
                min_dist=0.1, random_state=42,
            )
            coords = reducer.fit_transform(embeddings)
        else:
            coords = np.zeros((len(hosts), 2))

        for i, h in enumerate(hosts):
            h.embedding = embeddings[i].tolist()
            h.cluster_id = int(labels[i])
            h.umap_x = float(coords[i][0])
            h.umap_y = float(coords[i][1])

        if batch:
            batch.progress = 90
        session.commit()
        n_clusters = len({int(l) for l in labels if l != -1})
        return {"batch_id": batch_id, "clusters": n_clusters}
    finally:
        session.close()
