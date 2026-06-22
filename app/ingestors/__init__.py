"""Module 1 — Data Ingestion.

BaseIngestor defines the contract; NmapIngestor parses `nmap -oX` XML and
HttpxIngestor parses httpx JSON-lines. The Celery task normalizes everything
into the unified Host schema and bulk-loads via psycopg COPY.
"""
from __future__ import annotations

import io
import json
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from typing import Any, Dict, List

import psycopg

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.db.models import SessionLocal, Batch

settings = get_settings()


class BaseIngestor(ABC):
    """Contract: turn a raw scan blob into unified host dicts."""

    @abstractmethod
    def parse(self, raw: str) -> List[Dict[str, Any]]:
        ...

    @staticmethod
    def blank_host() -> Dict[str, Any]:
        return {
            "ip": "",
            "hostname": "",
            "open_ports": [],
            "banners": {},
            "http_title": "",
            "status_code": 0,
        }


class NmapIngestor(BaseIngestor):
    """Parses Nmap XML (`-oX`) output."""

    def parse(self, raw: str) -> List[Dict[str, Any]]:
        hosts: List[Dict[str, Any]] = []
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise ValueError(f"Invalid Nmap XML: {exc}") from exc

        for host_el in root.findall("host"):
            if host_el.find("status") is not None and \
                    host_el.find("status").get("state") != "up":
                continue
            host = self.blank_host()

            for addr in host_el.findall("address"):
                if addr.get("addrtype") in ("ipv4", "ipv6"):
                    host["ip"] = addr.get("addr", "")

            hostnames = host_el.find("hostnames")
            if hostnames is not None:
                hn = hostnames.find("hostname")
                if hn is not None:
                    host["hostname"] = hn.get("name", "")

            ports_el = host_el.find("ports")
            if ports_el is not None:
                for port in ports_el.findall("port"):
                    state = port.find("state")
                    if state is None or state.get("state") != "open":
                        continue
                    portid = int(port.get("portid", "0"))
                    host["open_ports"].append(portid)
                    svc = port.find("service")
                    if svc is not None:
                        banner = " ".join(
                            filter(None, [svc.get("product"), svc.get("version")])
                        )
                        host["banners"][str(portid)] = banner or svc.get("name", "")

            if host["ip"]:
                hosts.append(host)
        return hosts


class HttpxIngestor(BaseIngestor):
    """Parses httpx JSON output (either a JSON array or JSON-lines)."""

    def parse(self, raw: str) -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        raw = raw.strip()
        if not raw:
            return records

        # Try a single JSON array first, then fall back to JSON-lines.
        try:
            data = json.loads(raw)
            records = data if isinstance(data, list) else [data]
        except json.JSONDecodeError:
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

        hosts: List[Dict[str, Any]] = []
        for rec in records:
            host = self.blank_host()
            host["ip"] = rec.get("host", "") or rec.get("a", [""])[0] if isinstance(
                rec.get("a"), list
            ) else rec.get("host", "")
            host["hostname"] = (
                rec.get("input")
                or rec.get("url", "")
                or rec.get("host", "")
            )
            host["http_title"] = rec.get("title", "") or ""
            host["status_code"] = int(rec.get("status_code", 0) or 0)
            port = rec.get("port")
            if port:
                try:
                    host["open_ports"].append(int(port))
                except (TypeError, ValueError):
                    pass
            tech = rec.get("tech") or rec.get("technologies")
            if tech:
                host["banners"]["http"] = ", ".join(tech) if isinstance(tech, list) else str(tech)
            if host["ip"] or host["hostname"]:
                hosts.append(host)
        return hosts


def _merge_hosts(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merge records that share the same IP so Nmap + httpx combine cleanly."""
    merged: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        key = row["ip"] or row["hostname"]
        if not key:
            continue
        if key not in merged:
            merged[key] = row
            merged[key]["open_ports"] = sorted(set(row["open_ports"]))
            continue
        target = merged[key]
        target["hostname"] = target["hostname"] or row["hostname"]
        target["http_title"] = target["http_title"] or row["http_title"]
        target["status_code"] = target["status_code"] or row["status_code"]
        target["open_ports"] = sorted(set(target["open_ports"]) | set(row["open_ports"]))
        target["banners"].update(row["banners"])
    return list(merged.values())


def _copy_hosts(batch_id: int, hosts: List[Dict[str, Any]]) -> int:
    """Bulk insert hosts using psycopg COPY for throughput."""
    if not hosts:
        return 0
    conn_str = settings.database_url
    with psycopg.connect(conn_str) as conn:
        with conn.cursor() as cur:
            with cur.copy(
                "COPY hosts (batch_id, ip, hostname, open_ports, banners, "
                "http_title, status_code) FROM STDIN"
            ) as copy:
                for h in hosts:
                    ports = "{" + ",".join(str(p) for p in h["open_ports"]) + "}"
                    copy.write_row(
                        (
                            batch_id,
                            h["ip"],
                            h["hostname"],
                            ports,
                            json.dumps(h["banners"]),
                            h["http_title"][:1024],
                            h["status_code"],
                        )
                    )
        conn.commit()
    return len(hosts)


@celery_app.task(name="ingest_scan_task")
def ingest_scan_task(batch_id: int, files: List[Dict[str, str]]) -> Dict[str, Any]:
    """`files`: list of {"kind": "nmap"|"httpx", "content": "<raw>"}."""
    session = SessionLocal()
    try:
        batch = session.get(Batch, batch_id)
        if batch:
            batch.status = "ingesting"
            session.commit()

        all_rows: List[Dict[str, Any]] = []
        for f in files:
            kind = f.get("kind", "").lower()
            content = f.get("content", "")
            if kind == "nmap":
                all_rows.extend(NmapIngestor().parse(content))
            elif kind == "httpx":
                all_rows.extend(HttpxIngestor().parse(content))
            else:
                # best-effort autodetect
                if content.lstrip().startswith("<"):
                    all_rows.extend(NmapIngestor().parse(content))
                else:
                    all_rows.extend(HttpxIngestor().parse(content))

        merged = _merge_hosts(all_rows)
        count = _copy_hosts(batch_id, merged)

        if batch:
            batch.status = "ingested"
            batch.progress = 25
            session.commit()
        return {"batch_id": batch_id, "ingested": count}
    except Exception as exc:  # noqa: BLE001
        if batch := session.get(Batch, batch_id):
            batch.status = "failed"
            session.commit()
        raise exc
    finally:
        session.close()
