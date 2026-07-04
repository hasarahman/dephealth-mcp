"""Async client for Google's deps.dev API (free, no API key).

Provides package health metadata: latest version, release recency,
licenses, deprecation status.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

API = "https://api.deps.dev/v3"

# OSV ecosystem name -> deps.dev system path segment
SYSTEMS = {"npm": "npm", "PyPI": "pypi", "Go": "go", "crates.io": "cargo"}


async def get_package(
    client: httpx.AsyncClient, ecosystem: str, name: str
) -> dict[str, Any] | None:
    """Return {latest_version, latest_published_at, is_deprecated} or None if unknown."""
    system = SYSTEMS.get(ecosystem)
    if system is None:
        return None
    resp = await client.get(
        f"{API}/systems/{system}/packages/{quote(name, safe='')}"
    )
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    default = next(
        (v for v in resp.json().get("versions", []) if v.get("isDefault")), None
    )
    if default is None:
        return None
    return {
        "latest_version": default["versionKey"]["version"],
        "latest_published_at": default.get("publishedAt"),
        "is_deprecated": default.get("isDeprecated", False),
    }


async def get_version(
    client: httpx.AsyncClient, ecosystem: str, name: str, version: str
) -> dict[str, Any] | None:
    """Return {licenses, published_at} for one version, or None if unknown."""
    system = SYSTEMS.get(ecosystem)
    if system is None:
        return None
    resp = await client.get(
        f"{API}/systems/{system}/packages/{quote(name, safe='')}/versions/{quote(version, safe='')}"
    )
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    data = resp.json()
    return {
        "licenses": data.get("licenses", []),
        "published_at": data.get("publishedAt"),
    }
