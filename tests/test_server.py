"""In-process tests: fastmcp.Client connects straight to the server
object in memory — full MCP protocol, no subprocess or network transport.

The OSV/deps.dev calls are live (both APIs are free and keyless), using
lodash 4.17.20 as a stable known-vulnerable fixture.
"""

import json

import pytest
from fastmcp import Client

from dephealth_mcp.server import mcp


@pytest.fixture
def vulnerable_project(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"lodash": "4.17.20"}})
    )
    (tmp_path / "requirements.txt").write_text(
        "# comment line\nrequests==2.31.0\nflask\n"
    )
    return tmp_path


async def test_lists_capabilities():
    async with Client(mcp) as client:
        tools = {t.name for t in await client.list_tools()}
        assert tools == {"audit_project", "check_package"}
        resources = {str(r.uri) for r in await client.list_resources()}
        assert "dephealth://ecosystems" in resources
        prompts = {p.name for p in await client.list_prompts()}
        assert "security_review" in prompts


async def test_audit_project_finds_known_vulns(vulnerable_project):
    async with Client(mcp) as client:
        result = await client.call_tool(
            "audit_project", {"path": str(vulnerable_project)}
        )
    report = result.data
    assert set(report.manifests_found) == {"package.json", "requirements.txt"}
    assert report.dependencies_checked == 2  # lodash + requests; flask unpinned
    assert report.unpinned_skipped == ["flask"]
    lodash = next(p for p in report.vulnerable_packages if p.name == "lodash")
    assert lodash.vulnerability_count >= 4
    assert any(v.fixed_in == "4.17.21" for v in lodash.vulnerabilities)
    severities = [v.severity for v in lodash.vulnerabilities]
    assert severities == sorted(
        severities, key=lambda s: {"CRITICAL": 0, "HIGH": 1}.get(s, 2)
    )


async def test_audit_project_rejects_bad_path():
    async with Client(mcp) as client:
        with pytest.raises(Exception, match="Not a directory"):
            await client.call_tool("audit_project", {"path": "/nope/nothing"})


async def test_check_package_flags_vulnerable_version():
    async with Client(mcp) as client:
        result = await client.call_tool(
            "check_package",
            {"ecosystem": "npm", "name": "lodash", "version": "4.17.20"},
        )
    check = result.data
    assert check.verdict == "avoid"
    assert check.latest_version != "4.17.20"
    assert "MIT" in check.licenses
    assert any(v.cve == "CVE-2021-23337" for v in check.vulnerabilities)


async def test_check_package_latest_is_not_avoid():
    async with Client(mcp) as client:
        result = await client.call_tool(
            "check_package", {"ecosystem": "PyPI", "name": "httpx"}
        )
    check = result.data
    assert check.version == check.latest_version
    assert check.verdict in ("ok", "caution")


async def test_check_package_dedupes_records_sharing_a_cve():
    # OSV has both a GHSA and a PYSEC record for PyYAML's CVE-2020-14343;
    # the report must carry it once, with the better-scored record.
    async with Client(mcp) as client:
        result = await client.call_tool(
            "check_package",
            {"ecosystem": "PyPI", "name": "pyyaml", "version": "5.3.1"},
        )
    check = result.data
    cves = [v.cve for v in check.vulnerabilities if v.cve]
    assert len(cves) == len(set(cves))
    match = next(v for v in check.vulnerabilities if v.cve == "CVE-2020-14343")
    assert match.severity == "CRITICAL"


async def test_ecosystems_resource():
    async with Client(mcp) as client:
        contents = await client.read_resource("dephealth://ecosystems")
    data = json.loads(contents[0].text)
    assert set(data) == {"npm", "PyPI", "Go", "crates.io"}
    assert "go.mod" in data["Go"]
