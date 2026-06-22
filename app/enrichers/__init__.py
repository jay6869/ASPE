"""Module 2 — Feature Extraction & Enrichment.

Fingerprinter (Wappalyzer), async sensitive-path probing (aiohttp), and geo
enrichment (MaxMind GeoLite2 with CSV fallback).
"""
from __future__ import annotations

import asyncio
import csv
import os
from typing import Any, Dict, List, Optional

import aiohttp

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.db.models import SessionLocal, Batch, Host

settings = get_settings()

SENSITIVE_PATHS: List[str] = [
    "/admin", "/administrator", "/.git/HEAD", "/.git/config", "/.env",
    "/.env.local", "/grafana", "/jenkins", "/phpmyadmin", "/pma",
    "/wp-admin", "/wp-login.php", "/server-status", "/.svn/entries",
    "/config.php", "/backup.zip", "/db.sql", "/api/swagger.json",
    "/swagger-ui.html", "/actuator", "/actuator/health", "/metrics",
    "/.aws/credentials", "/.ssh/id_rsa", "/console", "/manager/html",
    "/solr/", "/kibana", "/elasticsearch", "/debug", "/info.php",
    "/robots.txt",
]

# Paths whose presence is materially dangerous (used by ExposureScorer too).
HIGH_VALUE_PATHS = {"/.env", "/.git/HEAD", "/.git/config", "/.aws/credentials",
                    "/.ssh/id_rsa", "/db.sql", "/backup.zip"}


# --------------------------------------------------------------------------- #
# Fingerprinting
# --------------------------------------------------------------------------- #
class Fingerprinter:
    """Detect technologies with python-wappalyzer (lazy-loaded)."""

    _wappalyzer = None

    @classmethod
    def _engine(cls):
        if cls._wappalyzer is None:
            try:
                from Wappalyzer import Wappalyzer
                cls._wappalyzer = Wappalyzer.latest()
            except Exception:  # noqa: BLE001
                cls._wappalyzer = False  # mark as unavailable
        return cls._wappalyzer

    @classmethod
    async def detect(cls, url: str, session: aiohttp.ClientSession) -> List[str]:
        engine = cls._engine()
        if not engine:
            return []
        try:
            from Wappalyzer import WebPage
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=8),
                                   ssl=False) as resp:
                body = await resp.text(errors="ignore")
                headers = {k: v for k, v in resp.headers.items()}
            page = WebPage(url, body, headers)
            results = engine.analyze_with_versions(page)
            out: List[str] = []
            for name, meta in results.items():
                versions = meta.get("versions") or []
                out.append(f"{name} {versions[0]}" if versions else name)
            return out
        except Exception:  # noqa: BLE001
            return []


# --------------------------------------------------------------------------- #
# Sensitive path discovery
# --------------------------------------------------------------------------- #
async def _probe_path(session: aiohttp.ClientSession, base: str, path: str) -> Optional[str]:
    url = base.rstrip("/") + path
    try:
        async with session.get(
            url, timeout=aiohttp.ClientTimeout(total=6), ssl=False,
            allow_redirects=False,
        ) as resp:
            # Treat 200/401/403 as "exists / interesting".
            if resp.status in (200, 401, 403):
                return path
    except (aiohttp.ClientError, asyncio.TimeoutError, UnicodeError):
        return None
    return None


async def discover_paths(base_url: str) -> List[str]:
    connector = aiohttp.TCPConnector(limit=20, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [_probe_path(session, base_url, p) for p in SENSITIVE_PATHS]
        found = await asyncio.gather(*tasks, return_exceptions=True)
    return [p for p in found if isinstance(p, str)]


# --------------------------------------------------------------------------- #
# Geo enrichment
# --------------------------------------------------------------------------- #
class GeoEnricher:
    _reader = None
    _csv_cache: Optional[Dict[str, Dict[str, str]]] = None

    @classmethod
    def _maxmind(cls):
        if cls._reader is None:
            if os.path.exists(settings.geolite_db_path):
                try:
                    import geoip2.database
                    cls._reader = geoip2.database.Reader(settings.geolite_db_path)
                except Exception:  # noqa: BLE001
                    cls._reader = False
            else:
                cls._reader = False
        return cls._reader

    @classmethod
    def _csv(cls) -> Dict[str, Dict[str, str]]:
        if cls._csv_cache is None:
            cls._csv_cache = {}
            if os.path.exists(settings.geolite_csv_fallback):
                with open(settings.geolite_csv_fallback, newline="") as fh:
                    for row in csv.DictReader(fh):
                        cls._csv_cache[row.get("ip_prefix", "")] = row
        return cls._csv_cache

    @classmethod
    def lookup(cls, ip: str) -> Dict[str, str]:
        reader = cls._maxmind()
        if reader:
            try:
                resp = reader.city(ip)
                return {
                    "country": resp.country.iso_code or "",
                    "asn": "",
                    "organization": resp.traits.isp or "",
                }
            except Exception:  # noqa: BLE001
                pass
        # CSV fallback: match on /16 or /8 prefix.
        csv_map = cls._csv()
        for prefix in (".".join(ip.split(".")[:2]), ip.split(".")[0]):
            if prefix in csv_map:
                row = csv_map[prefix]
                return {
                    "country": row.get("country", ""),
                    "asn": row.get("asn", ""),
                    "organization": row.get("organization", ""),
                }
        return {"country": "", "asn": "", "organization": ""}


def _host_base_url(host: Host) -> str:
    target = host.hostname or host.ip
    if target.startswith("http"):
        return target
    scheme = "https" if 443 in (host.open_ports or []) else "http"
    return f"{scheme}://{target}"


async def _enrich_one(host_row: Dict[str, Any]) -> Dict[str, Any]:
    base = host_row["base_url"]
    connector = aiohttp.TCPConnector(limit=20, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        tech_task = Fingerprinter.detect(base, session)
        path_task = discover_paths(base)
        tech, paths = await asyncio.gather(tech_task, path_task)
    geo = GeoEnricher.lookup(host_row["ip"])
    return {
        "id": host_row["id"],
        "technologies": tech,
        "sensitive_paths": paths,
        **geo,
    }


@celery_app.task(name="enrich_batch_task")
def enrich_batch_task(batch_id: int) -> Dict[str, Any]:
    session = SessionLocal()
    try:
        batch = session.get(Batch, batch_id)
        if batch:
            batch.status = "enriching"
            session.commit()

        hosts = session.query(Host).filter(Host.batch_id == batch_id).all()
        host_rows = [
            {"id": h.id, "ip": h.ip, "base_url": _host_base_url(h)} for h in hosts
        ]

        async def run_all() -> List[Dict[str, Any]]:
            sem = asyncio.Semaphore(25)

            async def guarded(row):
                async with sem:
                    return await _enrich_one(row)

            return await asyncio.gather(*[guarded(r) for r in host_rows])

        results = asyncio.run(run_all())

        by_id = {r["id"]: r for r in results}
        for h in hosts:
            r = by_id.get(h.id)
            if not r:
                continue
            h.technologies = r["technologies"]
            h.sensitive_paths = r["sensitive_paths"]
            h.country = r["country"]
            h.asn = r["asn"]
            h.organization = r["organization"]
        if batch:
            batch.progress = 55
        session.commit()
        return {"batch_id": batch_id, "enriched": len(hosts)}
    finally:
        session.close()
