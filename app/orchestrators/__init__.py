"""Module 5 — AI Orchestrator.

DeepSeekOrchestrator wraps the OpenAI-compatible DeepSeek endpoint. It performs
batch prioritization, cluster naming, and the executive summary. All responses
are Redis-cached. If the API fails, callers fall back to algorithmic scores.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from openai import OpenAI

from app.core.cache import cache_key, get_cached, set_cached
from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.clustering import host_to_paragraph
from app.db.models import SessionLocal, Batch, Host, Cluster

settings = get_settings()


class DeepSeekOrchestrator:
    def __init__(self) -> None:
        self.enabled = bool(settings.deepseek_api_key)
        self.client: Optional[OpenAI] = None
        if self.enabled:
            self.client = OpenAI(
                api_key=settings.deepseek_api_key,
                base_url=settings.deepseek_base_url,
            )
        self.model = settings.deepseek_model

    # ----------------------------------------------------------------- #
    def _chat(self, system: str, user: str, cache_ns: str) -> Optional[str]:
        ck = cache_key(cache_ns, {"s": system, "u": user, "m": self.model})
        cached = get_cached(ck)
        if cached is not None:
            return cached
        if not self.enabled or not self.client:
            return None
        try:
            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                temperature=0.2,
                max_tokens=4000,
                response_format={"type": "json_object"},
            )
            content = resp.choices[0].message.content
            set_cached(ck, content)
            return content
        except Exception:  # noqa: BLE001
            return None

    # ----------------------------------------------------------------- #
    def prioritize(self, hosts: List[Host]) -> List[Dict[str, Any]]:
        """Return Top-50 ranking. Falls back to algorithmic order on failure."""
        payload = [
            {
                "host_id": h.id,
                "hostname": h.hostname or h.ip,
                "ports": h.open_ports,
                "tech": h.technologies,
                "exposed_paths": h.sensitive_paths,
                "algo_score": h.priority_score,
                "anomaly": h.anomaly_score,
                "exposure": h.exposure_score,
                "business": h.business_value_score,
                "cve": h.cve_score,
                "top_cves": [c.get("id") for c in (h.cves or [])][:3],
            }
            for h in hosts[:200]
        ]
        system = (
            "You are an elite offensive-security target-prioritization engine. "
            "Given enriched host data, select and rank the 50 most valuable "
            "targets for a penetration test. Reward anomalies, dangerous "
            "exposures (.env, .git, admin panels), high business value "
            "(prod/api/internal/vpn), and exploitable CVEs. Penalize dev/test/"
            "staging. Respond with STRICT JSON only, shaped as "
            '{"targets": [{"host_id": int, "priority_score": 0-100, '
            '"rank_reason": "two sentences", "next_step": "one concrete '
            'terminal command", "attack_chain": "Recon -> Exploit -> ..."}]}. '
            "Return at most 50 entries, highest priority first."
        )
        user = json.dumps({"hosts": payload})
        raw = self._chat(system, user, cache_ns="prioritize")

        if raw:
            try:
                parsed = json.loads(raw)
                targets = parsed.get("targets", parsed if isinstance(parsed, list) else [])
                if targets:
                    return targets[:50]
            except (json.JSONDecodeError, AttributeError):
                pass

        # ---- Fallback: pure algorithmic ranking, no AI explanation ----
        ranked = sorted(hosts, key=lambda h: h.priority_score, reverse=True)[:50]
        return [
            {
                "host_id": h.id,
                "priority_score": round(h.priority_score, 1),
                "rank_reason": "Ranked by weighted algorithmic score "
                               "(AI explanation unavailable).",
                "next_step": f"nmap -sV -p {','.join(map(str, h.open_ports[:5]))} "
                             f"{h.hostname or h.ip}",
                "attack_chain": "Recon -> Manual Review",
            }
            for h in ranked
        ]

    # ----------------------------------------------------------------- #
    def name_cluster(self, sample: List[Host]) -> Dict[str, str]:
        descriptions = [host_to_paragraph(h) for h in sample[:8]]
        system = (
            "You name clusters of internet hosts for a security campaign. "
            "Given sample host descriptions, return STRICT JSON "
            '{"cluster_name": "punchy 2-4 word name", '
            '"cluster_description": "one sentence"}. Examples of good names: '
            '"The Crown Jewel APIs", "WordPress Graveyard", '
            '"Forgotten Staging Boxes".'
        )
        user = json.dumps({"hosts": descriptions})
        raw = self._chat(system, user, cache_ns="cluster_name")
        if raw:
            try:
                parsed = json.loads(raw)
                return {
                    "cluster_name": parsed.get("cluster_name", "Unnamed Cluster"),
                    "cluster_description": parsed.get("cluster_description", ""),
                }
            except json.JSONDecodeError:
                pass
        return {"cluster_name": "Unnamed Cluster",
                "cluster_description": "AI naming unavailable."}

    # ----------------------------------------------------------------- #
    def executive_summary(self, hosts: List[Host], n_clusters: int) -> str:
        top = sorted(hosts, key=lambda h: h.priority_score, reverse=True)[:10]
        stats = {
            "total_hosts": len(hosts),
            "clusters": n_clusters,
            "hosts_with_exposed_secrets": sum(
                1 for h in hosts if h.sensitive_paths
            ),
            "top_targets": [
                {"host": h.hostname or h.ip, "score": h.priority_score}
                for h in top
            ],
        }
        system = (
            "You write a concise executive summary for a penetration-test "
            "campaign. 3-4 sentences. Highlight the riskiest exposures and the "
            "single highest-value target. Return STRICT JSON "
            '{"summary": "..."}.'
        )
        raw = self._chat(system, json.dumps(stats), cache_ns="exec_summary")
        if raw:
            try:
                return json.loads(raw).get("summary", "")
            except json.JSONDecodeError:
                pass
        return (
            f"Campaign covers {len(hosts)} hosts across {n_clusters} clusters. "
            f"{stats['hosts_with_exposed_secrets']} hosts expose sensitive paths. "
            "AI summary unavailable; showing algorithmic ranking."
        )


@celery_app.task(name="prioritize_batch_task")
def prioritize_batch_task(batch_id: int) -> Dict[str, Any]:
    session = SessionLocal()
    try:
        batch = session.get(Batch, batch_id)
        orchestrator = DeepSeekOrchestrator()
        hosts = (
            session.query(Host)
            .filter(Host.batch_id == batch_id)
            .order_by(Host.priority_score.desc())
            .all()
        )

        # 1) Top-50 prioritization with AI reasoning.
        targets = orchestrator.prioritize(hosts)
        by_id = {h.id: h for h in hosts}
        for t in targets:
            h = by_id.get(t.get("host_id"))
            if not h:
                continue
            ai_score = t.get("priority_score")
            if isinstance(ai_score, (int, float)):
                h.priority_score = float(ai_score)
            h.rank_reason = t.get("rank_reason", "")[:2000]
            h.next_step = t.get("next_step", "")[:2000]
            h.attack_chain = t.get("attack_chain", "")[:512]

        # 2) Name each cluster.
        clusters: Dict[int, List[Host]] = {}
        for h in hosts:
            if h.cluster_id is not None and h.cluster_id != -1:
                clusters.setdefault(h.cluster_id, []).append(h)
        session.query(Cluster).filter(Cluster.batch_id == batch_id).delete()
        n_clusters = len(clusters)
        for cid, members in clusters.items():
            named = orchestrator.name_cluster(members)
            session.add(Cluster(
                batch_id=batch_id, cluster_id=cid,
                name=named["cluster_name"],
                description=named["cluster_description"],
            ))

        # 3) Executive summary.
        if batch:
            batch.summary = orchestrator.executive_summary(hosts, n_clusters)
            batch.status = "done"
            batch.progress = 100
        session.commit()
        return {"batch_id": batch_id, "ranked": len(targets), "clusters": n_clusters}
    finally:
        session.close()


@celery_app.task(name="run_full_pipeline_task")
def run_full_pipeline_task(batch_id: int) -> Dict[str, Any]:
    """Chain enrichment -> scoring -> clustering -> prioritization."""
    from app.enrichers import enrich_batch_task
    from app.scorers import score_batch_task
    from app.clustering import cluster_batch_task

    enrich_batch_task(batch_id)
    score_batch_task(batch_id)
    cluster_batch_task(batch_id)
    return prioritize_batch_task(batch_id)
