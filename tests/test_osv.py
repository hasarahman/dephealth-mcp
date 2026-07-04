"""Unit tests for OSV record summarization (no network)."""

from dephealth_mcp.osv import summarize_vuln

# Shaped like GHSA-w24h-v9qh-8gxj: one fixed version per release branch.
DJANGO_STYLE_RECORD = {
    "id": "GHSA-test",
    "aliases": ["CVE-2022-28346"],
    "summary": "SQL Injection in Django",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "django"},
            "ranges": [
                {"events": [{"introduced": "2.2"}, {"fixed": "2.2.28"}]},
                {"events": [{"introduced": "3.2"}, {"fixed": "3.2.13"}]},
                {"events": [{"introduced": "4.0"}, {"fixed": "4.0.4"}]},
            ],
        }
    ],
}


def test_fixed_in_picks_lowest_fix_above_installed_version():
    s = summarize_vuln(DJANGO_STYLE_RECORD, "PyPI", "django", current="3.2.0")
    assert s["fixed_in"] == "3.2.13"  # not the 2.2 backport, not the 4.0 jump


def test_fixed_in_falls_back_to_highest_when_no_fix_is_ahead():
    s = summarize_vuln(DJANGO_STYLE_RECORD, "PyPI", "django", current="9.0.0")
    assert s["fixed_in"] == "4.0.4"


def test_fixed_in_without_current_version_uses_highest():
    s = summarize_vuln(DJANGO_STYLE_RECORD, "PyPI", "django")
    assert s["fixed_in"] == "4.0.4"
    assert s["cve"] == "CVE-2022-28346"
    assert s["severity"] == "CRITICAL"
