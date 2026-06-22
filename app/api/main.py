"""Module 6 — Web API.

REST + WebSocket endpoints for scans, prioritization, and cluster retrieval.
All mutating endpoints require the X-API-Key header.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List

from fastapi import (
    Depends,
    FastAPI,
    File,
    HTTPException,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware

from app.core.auth import require_api_key
from app.db.models import SessionLocal, Batch, Host, Cluster, init_db
from app.ingestors import ingest_scan_task
from app.orchestrators import run_full_pipeline_task, prioritize_batch_task

app = FastAPI(title="Attack Surface Prioritization Engine", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup() -> None:
    init_db()


@app.get("/api/v1/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/scans", dependencies=[Depends(require_api_key)])
async def create_scan(
    files: List[UploadFile] = File(...),
    name: str = "scan",
) -> Dict[str, Any]:
    """Upload Nmap XML / httpx JSON files and start ingestion."""
    session = SessionLocal()
    try:
        batch = Batch(name=name, status="created")
        session.add(batch)
        session.commit()
        batch_id = batch.id
    finally:
        session.close()

    parsed_files: List[Dict[str, str]] = []
    for f in files:
        content = (await f.read()).decode("utf-8", errors="ignore")
        kind = "nmap" if (f.filename or "").endswith(".xml") or content.lstrip().startswith("<") else "httpx"
        parsed_files.append({"kind": kind, "content": content})

    ingest_scan_task.delay(batch_id, parsed_files)
    return {"batch_id": batch_id, "status": "ingesting"}


@app.post("/api/v1/prioritize", dependencies=[Depends(require_api_key)])
def prioritize(batch_id: int) -> Dict[str, Any]:
    """Trigger the full enrich -> score -> cluster -> DeepSeek pipeline."""
    session = SessionLocal()
    try:
        if not session.get(Batch, batch_id):
            raise HTTPException(404, "Batch not found")
    finally:
        session.close()
    run_full_pipeline_task.delay(batch_id)
    return {"batch_id": batch_id, "status": "processing"}


@app.post("/api/v1/prioritize/rerank", dependencies=[Depends(require_api_key)])
def rerank(batch_id: int) -> Dict[str, Any]:
    """Re-run only the DeepSeek ranking (uses cached enrichment/scores)."""
    prioritize_batch_task.delay(batch_id)
    return {"batch_id": batch_id, "status": "reranking"}


@app.get("/api/v1/scans/{batch_id}", dependencies=[Depends(require_api_key)])
def get_scan(batch_id: int) -> Dict[str, Any]:
    session = SessionLocal()
    try:
        batch = session.get(Batch, batch_id)
        if not batch:
            raise HTTPException(404, "Batch not found")
        hosts = (
            session.query(Host)
            .filter(Host.batch_id == batch_id)
            .order_by(Host.priority_score.desc())
            .limit(50)
            .all()
        )
        return {
            "batch_id": batch.id,
            "status": batch.status,
            "progress": batch.progress,
            "summary": batch.summary,
            "top_hosts": [_host_dict(h) for h in hosts],
        }
    finally:
        session.close()


@app.get("/api/v1/clusters/{batch_id}", dependencies=[Depends(require_api_key)])
def get_clusters(batch_id: int) -> Dict[str, Any]:
    session = SessionLocal()
    try:
        clusters = session.query(Cluster).filter(Cluster.batch_id == batch_id).all()
        hosts = session.query(Host).filter(Host.batch_id == batch_id).all()
        cluster_meta = {c.cluster_id: {"name": c.name, "description": c.description}
                        for c in clusters}
        points = [
            {
                "host_id": h.id,
                "hostname": h.hostname or h.ip,
                "x": h.umap_x,
                "y": h.umap_y,
                "cluster_id": h.cluster_id,
                "priority_score": h.priority_score,
            }
            for h in hosts
        ]
        return {"clusters": cluster_meta, "points": points}
    finally:
        session.close()


@app.websocket("/api/v1/scans/{batch_id}/status")
async def scan_status_ws(websocket: WebSocket, batch_id: int) -> None:
    """Live progress via WebSocket. Auth via ?api_key= query param."""
    await websocket.accept()
    from app.core.config import get_settings
    if websocket.query_params.get("api_key") != get_settings().api_key:
        await websocket.close(code=4401)
        return
    try:
        while True:
            session = SessionLocal()
            try:
                batch = session.get(Batch, batch_id)
                if not batch:
                    await websocket.send_json({"error": "not found"})
                    break
                await websocket.send_json({
                    "batch_id": batch.id,
                    "status": batch.status,
                    "progress": batch.progress,
                })
                if batch.status in ("done", "failed"):
                    break
            finally:
                session.close()
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        return


def _host_dict(h: Host) -> Dict[str, Any]:
    return {
        "host_id": h.id,
        "hostname": h.hostname or h.ip,
        "ip": h.ip,
        "open_ports": h.open_ports,
        "technologies": h.technologies,
        "sensitive_paths": h.sensitive_paths,
        "country": h.country,
        "organization": h.organization,
        "priority_score": round(h.priority_score, 1),
        "scores": {
            "anomaly": round(h.anomaly_score, 1),
            "exposure": round(h.exposure_score, 1),
            "business_value": round(h.business_value_score, 1),
            "cve": round(h.cve_score, 1),
        },
        "cves": h.cves,
        "rank_reason": h.rank_reason,
        "next_step": h.next_step,
        "attack_chain": h.attack_chain,
        "cluster_id": h.cluster_id,
    }
