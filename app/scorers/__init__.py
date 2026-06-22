"""Module 3 — The Scoring Engine.

Priority = 0.35*Anomaly + 0.30*Exposure + 0.20*BusinessValue + 0.15*CVE
All sub-scores are normalized to 0..100 before weighting.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

import httpx
import numpy as np
from sklearn.ensemble import IsolationForest

from app.core.celery_app import celery_app
from app.core.cache import cache_key, get_cached, set_cached
from app.core.config import get_settings
from app.db.models import SessionLocal, Batch, Host
from app.enrichers import HIGH_VALUE_PATHS

settings = get_settings()

WEIGHTS = {"anomaly": 0.35, "exposure": 0.30, "business": 0.20, "cve": 0.15}

PATH_WEIGHTS = {
    "/.env": 45, "/.env.local": 45, "/.aws/credentials": 45,
    "/.git/HEAD": 40, "/.git/config": 40, "/.svn/entries": 40,
    "/.ssh/id_rsa": 40, "/db.sql": 40, "/backup.zip": 35,
    "/admin": 30, "/administrator": 30, "/wp-admin": 30,
    "/phpmyadmin": 30, "/pma": 30, "/manager/html": 30, "/jenkins": 30,
    "/grafana": 25, "/kibana": 25, "/solr/": 25, "/actuator": 25,
    "/console": 20, "/debug": 20, "/info.php": 15, "/metrics": 10,
}

POSITIVE_KEYWORDS = {
    "admin": 25, "prod": 25, "production": 25, "api": 20, "internal": 30,
    "vpn": 30, "gateway": 15, "vault": 30, "secure": 15, "payment": 30,
    "billing": 25, "db": 20, "database": 20, "jenkins": 20, "gitlab": 20,
}
NEGATIVE_KEYWORDS = {
    "dev": -20, "develop": -20, "staging": -15, "stage": -15, "test": -20,
    "qa": -15, "demo": -10, "sandbox": -15, "uat": -15, "local": -20,
}


def _clamp(v: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, v))


# --------------------------------------------------------------------------- #
class AnomalyScorer:
    """IsolationForest over numeric feature vectors of the batch."""

    @staticmethod
    def _vectorize(hosts: List[Host]) -> np.ndarray:
        # Build a tech vocabulary across the batch.
        vocab: Dict[str, int] = {}
        for h in hosts:
            for t in (h.technologies or []):
                key = t.split(" ")[0].lower()
                vocab.setdefault(key, len(vocab))
        rows = []
        for h in hosts:
            ports = h.open_ports or []
            tech_vec = [0] * max(len(vocab), 1)
            for t in (h.technologies or []):
                idx = vocab.get(t.split(" ")[0].lower())
                if idx is not None:
                    tech_vec[idx] = 1
            base = [
                len(ports),
                max(ports) if ports else 0,
                len(h.sensitive_paths or []),
                len(h.technologies or []),
                h.status_code or 0,
            ]
            rows.append(base + tech_vec)
        return np.array(rows, dtype=float)

    @classmethod
    def score(cls, hosts: List[Host]) -> Dict[int, float]:
        if len(hosts) < 4:
            return {h.id: 50.0 for h in hosts}
        x = cls._vectorize(hosts)
        model = IsolationForest(
            n_estimators=200, contamination="auto", random_state=42
        )
        model.fit(x)
        # Lower decision_function => more anomalous. Invert + normalize to 0..100.
        raw = -model.decision_function(x)
        lo, hi = raw.min(), raw.max()
        span = (hi - lo) or 1.0
        return {h.id: _clamp((raw[i] - lo) / span * 100.0)
                for i, h in enumerate(hosts)}


class ExposureScorer:
    @staticmethod
    def score(host: Host) -> float:
        total = 0
        for p in (host.sensitive_paths or []):
            total += PATH_WEIGHTS.get(p, 5)
        return _clamp(total)


class BusinessValueScorer:
    @staticmethod
    def score(host: Host) -> float:
        name = (host.hostname or host.ip or "").lower()
        score = 50.0  # neutral baseline
        for kw, w in POSITIVE_KEYWORDS.items():
            if re.search(rf"\b{re.escape(kw)}\b", name) or kw in name:
                score += w
        for kw, w in NEGATIVE_KEYWORDS.items():
            if re.search(rf"\b{re.escape(kw)}\b", name) or kw in name:
                score += w
        return _clamp(score)


class CVEScorer:
    """Query the NVD API for CVEs matching detected tech stacks."""

    NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    @classmethod
    def _query_nvd(cls, keyword: str) -> List[Dict[str, Any]]:
        ck = cache_key("nvd", keyword)
        cached = get_cached(ck)
        if cached is not None:
            return cached
        headers = {}
        if settings.nvd_api_key:
            headers["apiKey"] = settings.nvd_api_key
        params = {"keywordSearch": keyword, "resultsPerPage": 20}
        out: List[Dict[str, Any]] = []
        try:
            resp = httpx.get(cls.NVD_URL, params=params, headers=headers, timeout=15)
            if resp.status_code == 200:
                for item in resp.json().get("vulnerabilities", []):
                    cve = item.get("cve", {})
                    metrics = cve.get("metrics", {})
                    severity = 0.0
                    has_exploit = False
                    for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        if mkey in metrics and metrics[mkey]:
                            severity = metrics[mkey][0]["cvssData"]["baseScore"]
                            break
                    for ref in cve.get("references", []):
                        tags = ref.get("tags", [])
                        if "Exploit" in tags:
                            has_exploit = True
                            break
                    out.append({
                        "id": cve.get("id", ""),
                        "severity": severity,
                        "has_exploit": has_exploit,
                    })
        except Exception:  # noqa: BLE001
            out = []
        set_cached(ck, out, ttl=60 * 60 * 24)
        return out

    @classmethod
    def score(cls, host: Host) -> Dict[str, Any]:
        techs = host.technologies or []
        best = 0.0
        collected: List[Dict[str, Any]] = []
        for tech in techs[:5]:  # cap external calls
            cves = cls._query_nvd(tech)
            for c in cves:
                weighted = c["severity"] * 10.0  # CVSS 0..10 -> 0..100
                if c["has_exploit"]:
                    weighted = min(100.0, weighted + 15.0)
                best = max(best, weighted)
            collected.extend(cves[:3])
        # Deduplicate, keep most severe first.
        collected = sorted(
            {c["id"]: c for c in collected if c["id"]}.values(),
            key=lambda c: c["severity"], reverse=True,
        )[:10]
        return {"score": _clamp(best), "cves": collected}


@celery_app.task(name="score_batch_task")
def score_batch_task(batch_id: int) -> Dict[str, Any]:
    session = SessionLocal()
    try:
        batch = session.get(Batch, batch_id)
        if batch:
            batch.status = "scoring"
            session.commit()

        hosts = session.query(Host).filter(Host.batch_id == batch_id).all()
        anomaly_map = AnomalyScorer.score(hosts)

        for h in hosts:
            h.anomaly_score = anomaly_map.get(h.id, 50.0)
            h.exposure_score = ExposureScorer.score(h)
            h.business_value_score = BusinessValueScorer.score(h)
            cve_result = CVEScorer.score(h)
            h.cve_score = cve_result["score"]
            h.cves = cve_result["cves"]
            h.priority_score = round(
                WEIGHTS["anomaly"] * h.anomaly_score
                + WEIGHTS["exposure"] * h.exposure_score
                + WEIGHTS["business"] * h.business_value_score
                + WEIGHTS["cve"] * h.cve_score,
                2,
            )
        if batch:
            batch.progress = 80
        session.commit()
        return {"batch_id": batch_id, "scored": len(hosts)}
    finally:
        session.close()
