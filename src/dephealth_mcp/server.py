"""DepHealth MCP server.

Dependency security & health auditing for AI agents — no account, no API
key. Vulnerability data from OSV.dev, package health from deps.dev.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import BaseModel, Field

from dephealth_mcp import depsdev, osv
from dephealth_mcp.manifests import MANIFEST_FILES, Dependency, parse_project

mcp = FastMCP("DepHealth")

Ecosystem = Literal["npm", "PyPI", "Go", "crates.io"]

# Cap advisories per package to keep tool output token-lean for agents.
_MAX_VULNS_PER_PACKAGE = 5
_STALE_AFTER = timedelta(days=730)


class Vulnerability(BaseModel):
    id: str = Field(description="OSV advisory id (e.g. GHSA-...)")
    cve: str | None = Field(default=None, description="CVE alias if one exists")
    severity: str = Field(description="CRITICAL | HIGH | MODERATE | LOW | UNKNOWN")
    summary: str
    fixed_in: str | None = Field(default=None, description="Lowest version that fixes it")


class VulnerablePackage(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str
    version_is_range_floor: bool = Field(
        description="True when the manifest declared a range and this is its floor"
    )
    vulnerability_count: int
    vulnerabilities: list[Vulnerability] = Field(
        description=f"Worst first, capped at {_MAX_VULNS_PER_PACKAGE}"
    )


class AuditReport(BaseModel):
    path: str
    manifests_found: list[str]
    dependencies_checked: int
    unpinned_skipped: list[str] = Field(
        description="Dependencies without a resolvable version; not queried"
    )
    vulnerable_packages: list[VulnerablePackage]
    verdict: str


class CheckResult(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str
    latest_version: str | None
    licenses: list[str]
    released_at: str | None
    latest_release_at: str | None
    is_deprecated: bool
    vulnerabilities: list[Vulnerability]
    verdict: Literal["ok", "caution", "avoid"]
    reasons: list[str]


def _sorted_vulns(
    ids: list[str],
    records: dict[str, dict[str, Any]],
    ecosystem: str,
    name: str,
    current: str | None,
) -> list[Vulnerability]:
    summaries = [
        Vulnerability(**osv.summarize_vuln(records[i], ecosystem, name, current))
        for i in ids
        if i in records
    ]
    # OSV often carries multiple records (GHSA + PYSEC/...) for one CVE;
    # keep the best-scored record per CVE so agents don't see duplicates.
    best: dict[str, Vulnerability] = {}
    for v in summaries:
        key = v.cve or v.id
        prev = best.get(key)
        if prev is None or osv.severity_rank(v.severity) < osv.severity_rank(prev.severity):
            best[key] = v
    deduped = list(best.values())
    deduped.sort(key=lambda v: osv.severity_rank(v.severity))
    return deduped


@mcp.tool
async def audit_project(
    path: Annotated[str, Field(description="Absolute path to a project directory")],
) -> AuditReport:
    """Scan a project's dependency manifests (package.json, requirements.txt,
    pyproject.toml, go.mod, Cargo.toml) and report known vulnerabilities
    from the OSV.dev database. Use before deploying, reviewing, or adopting
    a codebase."""
    root = Path(path).expanduser()
    if not root.is_dir():
        raise ToolError(f"Not a directory: {path}")

    manifests, all_deps = parse_project(root)
    if not manifests:
        raise ToolError(
            f"No supported manifest found in {path}. "
            f"Looked for: {', '.join(MANIFEST_FILES)}"
        )

    pinned = [d for d in all_deps if d.version]
    unpinned = sorted(d.name for d in all_deps if not d.version)

    async with httpx.AsyncClient(timeout=30) as client:
        id_lists = await osv.query_batch(client, pinned)
        records = await osv.fetch_vulns(client, {i for ids in id_lists for i in ids})

    vulnerable: list[VulnerablePackage] = []
    for dep, ids in zip(pinned, id_lists):
        if not ids:
            continue
        vulns = _sorted_vulns(ids, records, dep.ecosystem, dep.name, dep.version)
        vulnerable.append(
            VulnerablePackage(
                ecosystem=dep.ecosystem,
                name=dep.name,
                version=dep.version,
                version_is_range_floor=dep.approximate,
                vulnerability_count=len(vulns),
                vulnerabilities=vulns[:_MAX_VULNS_PER_PACKAGE],
            )
        )
    vulnerable.sort(
        key=lambda p: min(
            (osv.severity_rank(v.severity) for v in p.vulnerabilities), default=9
        )
    )

    if vulnerable:
        worst = vulnerable[0].vulnerabilities[0].severity if vulnerable[0].vulnerabilities else "UNKNOWN"
        verdict = (
            f"{len(vulnerable)} of {len(pinned)} checked dependencies have known "
            f"vulnerabilities (worst severity: {worst}). Prioritize the fixes above."
        )
    else:
        verdict = f"No known vulnerabilities in {len(pinned)} checked dependencies."

    return AuditReport(
        path=str(root),
        manifests_found=manifests,
        dependencies_checked=len(pinned),
        unpinned_skipped=unpinned,
        vulnerable_packages=vulnerable,
        verdict=verdict,
    )


@mcp.tool
async def check_package(
    ecosystem: Ecosystem,
    name: Annotated[str, Field(description="Package name, e.g. 'lodash' or 'github.com/gin-gonic/gin'")],
    version: Annotated[
        str | None,
        Field(description="Version to check; omit to check the latest release"),
    ] = None,
) -> CheckResult:
    """Assess one package before adding or upgrading it: known
    vulnerabilities (OSV.dev) plus health signals (deps.dev) — latest
    version, license, release recency, deprecation. Returns a verdict:
    ok, caution, or avoid."""
    async with httpx.AsyncClient(timeout=30) as client:
        package = await depsdev.get_package(client, ecosystem, name)
        if version is None:
            if package is None:
                raise ToolError(
                    f"{ecosystem}/{name} not found on deps.dev; pass an explicit version"
                )
            version = package["latest_version"]

        dep = Dependency(ecosystem, name, version, False, "check_package")
        id_lists = await osv.query_batch(client, [dep])
        ids = id_lists[0] if id_lists else []
        records = await osv.fetch_vulns(client, set(ids))
        version_info = await depsdev.get_version(client, ecosystem, name, version)

    vulns = _sorted_vulns(ids, records, ecosystem, name, version)

    reasons: list[str] = []
    verdict: Literal["ok", "caution", "avoid"] = "ok"
    severities = {v.severity for v in vulns}
    if severities & {"CRITICAL", "HIGH"}:
        verdict = "avoid"
        reasons.append("has CRITICAL/HIGH severity vulnerabilities")
    elif vulns:
        verdict = "caution"
        reasons.append("has known vulnerabilities of lower severity")

    latest_at = package.get("latest_published_at") if package else None
    if latest_at:
        published = datetime.fromisoformat(latest_at.replace("Z", "+00:00"))
        if datetime.now(timezone.utc) - published > _STALE_AFTER:
            if verdict == "ok":
                verdict = "caution"
            reasons.append(f"no release since {latest_at[:10]} (possibly unmaintained)")
    if package and package.get("is_deprecated"):
        if verdict == "ok":
            verdict = "caution"
        reasons.append("latest version is marked deprecated")
    if not reasons:
        reasons.append("no known vulnerabilities; actively maintained")

    return CheckResult(
        ecosystem=ecosystem,
        name=name,
        version=version,
        latest_version=package["latest_version"] if package else None,
        licenses=(version_info or {}).get("licenses", []),
        released_at=(version_info or {}).get("published_at"),
        latest_release_at=latest_at,
        is_deprecated=bool(package and package.get("is_deprecated")),
        vulnerabilities=vulns[:_MAX_VULNS_PER_PACKAGE],
        verdict=verdict,
        reasons=reasons,
    )


@mcp.resource("dephealth://ecosystems")
def supported_ecosystems() -> dict[str, list[str]]:
    """Supported ecosystems and the manifest files scanned for each."""
    out: dict[str, list[str]] = {}
    for filename, ecosystem in MANIFEST_FILES.items():
        out.setdefault(ecosystem, []).append(filename)
    return out


@mcp.prompt
def security_review(project_path: str) -> str:
    """Guided dependency security review of a project."""
    return f"""Run a dependency security review of the project at {project_path}:

1. Call audit_project on it.
2. For each vulnerable package (worst severity first), call check_package
   on the fixed_in version to confirm the upgrade target is itself clean.
3. Produce a prioritized remediation list: package, current version,
   target version, severity, and the one-line reason.
4. Flag any unpinned_skipped dependencies as a hygiene issue.
Keep the final report short and actionable."""


def main() -> None:
    # stdio transport: the MCP client launches this process and speaks
    # JSON-RPC over stdin/stdout. Never print to stdout in this process.
    mcp.run()


if __name__ == "__main__":
    main()
