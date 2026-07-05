"""Unit tests for OSV record summarization (no network)."""

from dephealth_mcp.osv import _cvss3_score, summarize_vuln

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


def test_cvss3_base_scores_match_spec():
    # Canonical vectors with published FIRST base scores, incl. scope-changed.
    assert _cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert _cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert _cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert _cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N") == 3.3
    assert _cvss3_score("garbage") is None


# PYSEC-style record: a CVSS vector but no GitHub database_specific.severity.
CVSS_ONLY_RECORD = {
    "id": "PYSEC-0000",
    "aliases": ["CVE-0000-0000"],
    "summary": "Remote code execution",
    "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
    ],
}


def test_severity_falls_back_to_cvss_vector():
    # Without this, the record scores UNKNOWN and check_package would soften
    # its verdict from "avoid" to "caution".
    assert summarize_vuln(CVSS_ONLY_RECORD, "PyPI", "x")["severity"] == "CRITICAL"


def test_database_specific_severity_takes_precedence():
    record = {**CVSS_ONLY_RECORD, "database_specific": {"severity": "moderate"}}
    assert summarize_vuln(record, "PyPI", "x")["severity"] == "MODERATE"


def test_severity_unknown_for_unscored_vector_types():
    record = {"id": "X", "severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N"}]}
    assert summarize_vuln(record, "PyPI", "x")["severity"] == "UNKNOWN"


def test_severity_unknown_for_zero_impact_vector():
    # A 0.0 ("no impact") score is FIRST-rated None, not Low.
    record = {
        "id": "X",
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}
        ],
    }
    assert summarize_vuln(record, "PyPI", "x")["severity"] == "UNKNOWN"
