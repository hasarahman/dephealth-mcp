"""Async client for the OSV.dev vulnerability database (free, no API key).

Flow: POST /v1/querybatch returns only vulnerability IDs per package;
full records are then fetched from GET /v1/vulns/{id} with bounded
concurrency to stay polite toward the free API.
"""

from __future__ import annotations

import asyncio
import math
import re
from typing import Any

import httpx

from dephealth_mcp.manifests import Dependency

API = "https://api.osv.dev/v1"
_DETAIL_CONCURRENCY = 5

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}


def severity_rank(severity: str) -> int:
    return _SEVERITY_ORDER.get(severity.upper(), 4)


# CVSS v3.x base-score metric weights (FIRST CVSS v3.1 specification).
_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS3_PR = {  # privileges-required weight depends on scope
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}


def _cvss3_score(vector: str) -> float | None:
    """CVSS v3.x base score from a vector string, or None if unparseable."""
    m = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    try:
        scope = m["S"]
        av, ac, ui = _CVSS3["AV"][m["AV"]], _CVSS3["AC"][m["AC"]], _CVSS3["UI"][m["UI"]]
        pr = _CVSS3_PR[scope][m["PR"]]
        c, i, a = _CVSS3["C"][m["C"]], _CVSS3["I"][m["I"]], _CVSS3["A"][m["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    total = impact + exploitability
    raw = min(total if scope == "U" else 1.08 * total, 10)
    scaled = math.floor(raw * 100000 + 0.5)
    if scaled % 10000 == 0:  # CVSS roundup: round up to one decimal place
        return scaled / 100000
    return (scaled // 10000 + 1) / 10


def _cvss_band(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MODERATE"
    return "LOW"


def _extract_severity(vuln: dict[str, Any]) -> str:
    db = vuln.get("database_specific") or {}
    if isinstance(db.get("severity"), str):
        return db["severity"].upper()
    # No GitHub-style band: derive one from OSV's standard severity array,
    # which non-GitHub sources (PYSEC, ...) populate with a CVSS vector only.
    best = None
    for entry in vuln.get("severity") or []:
        if str(entry.get("type", "")).startswith("CVSS_V3"):
            score = _cvss3_score(entry.get("score", ""))
            # a 0.0 ("no impact") vector carries no usable band; skip it
            if score and (best is None or score > best):
                best = score
    return _cvss_band(best) if best is not None else "UNKNOWN"


def _version_key(version: str) -> tuple[int, ...]:
    """Lenient cross-ecosystem ordering key: leading numeric components."""
    parts = re.findall(r"\d+", version.split("-", 1)[0].split("+", 1)[0])
    return tuple(int(p) for p in parts) or (0,)


def _extract_fixed(
    vuln: dict[str, Any], ecosystem: str, name: str, current: str | None
) -> str | None:
    """Pick the upgrade target among a record's fixed versions.

    Advisories often carry one fixed version per release branch (e.g.
    Django 2.2.28 / 3.2.13 / 4.0.4); the right target is the lowest fix
    above the installed version, not the first one listed.
    """
    fixed: list[str] = []
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != ecosystem or pkg.get("name") != name:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    fixed.append(event["fixed"])
    if not fixed:
        return None
    if current:
        ahead = [f for f in fixed if _version_key(f) > _version_key(current)]
        if ahead:
            return min(ahead, key=_version_key)
    return max(fixed, key=_version_key)


def summarize_vuln(
    vuln: dict[str, Any], ecosystem: str, name: str, current: str | None = None
) -> dict[str, Any]:
    """Boil a full OSV record down to the fields an agent needs."""
    aliases = vuln.get("aliases", [])
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    return {
        "id": vuln.get("id"),
        "cve": cve,
        "severity": _extract_severity(vuln),
        "summary": (vuln.get("summary") or vuln.get("details", ""))[:200],
        "fixed_in": _extract_fixed(vuln, ecosystem, name, current),
    }


async def query_batch(
    client: httpx.AsyncClient, deps: list[Dependency]
) -> list[list[str]]:
    """Return, for each dependency, the list of OSV vulnerability IDs."""
    if not deps:
        return []
    queries = [
        {
            "package": {"name": d.name, "ecosystem": d.ecosystem},
            "version": d.version,
        }
        for d in deps
    ]
    resp = await client.post(f"{API}/querybatch", json={"queries": queries})
    resp.raise_for_status()
    results = resp.json().get("results", [])
    return [[v["id"] for v in (r.get("vulns") or [])] for r in results]


async def fetch_vulns(
    client: httpx.AsyncClient, ids: set[str]
) -> dict[str, dict[str, Any]]:
    """Fetch full OSV records for a set of IDs, keyed by ID."""
    sem = asyncio.Semaphore(_DETAIL_CONCURRENCY)

    async def fetch(vuln_id: str) -> tuple[str, dict[str, Any]]:
        async with sem:
            resp = await client.get(f"{API}/vulns/{vuln_id}")
            resp.raise_for_status()
            return vuln_id, resp.json()

    pairs = await asyncio.gather(*(fetch(i) for i in ids))
    return dict(pairs)
