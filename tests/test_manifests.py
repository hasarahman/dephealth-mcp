"""Unit tests for manifest parsing (no network)."""

from dephealth_mcp.manifests import parse_project


def test_pyproject_parses_poetry_dependencies(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[tool.poetry.dependencies]\n"
        'python = "^3.11"\n'
        'django = "^3.2.0"\n'
        'requests = "2.31.0"\n'
        'httpx = { version = ">=0.28", optional = true }\n'
        "numpy = [\n"
        '  { version = "^1.26", python = "<3.13" },\n'
        '  { version = "^2.0", python = ">=3.13" },\n'
        "]\n"
        "[tool.poetry.group.dev.dependencies]\n"
        'pytest = "^8.0"\n'
    )
    by_name = {d.name: d for d in parse_project(tmp_path)[1]}
    assert "python" not in by_name  # the interpreter, not a package
    assert by_name["django"].version == "3.2.0" and by_name["django"].approximate
    assert by_name["requests"].version == "2.31.0"
    assert not by_name["requests"].approximate  # exact pin
    assert by_name["httpx"].version == "0.28"  # table form, version extracted
    assert by_name["numpy"].version == "1.26"  # multi-constraint list, not dropped
    assert by_name["pytest"].version == "8.0"  # group deps included


def test_requirements_follows_r_includes(tmp_path):
    (tmp_path / "requirements.txt").write_text("-r base.txt\ndjango==3.2.0\n")
    (tmp_path / "base.txt").write_text("requests==2.31.0\n")
    names = {d.name for d in parse_project(tmp_path)[1]}
    assert names == {"django", "requests"}  # base.txt pulled in via -r


def test_requirements_include_attached_and_quoted_forms(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        '-rbase.txt\n'  # attached to the short flag
        '--requirement=extra.txt\n'  # glued with =
        '-r "with space.txt"\n'  # quoted path containing a space
    )
    (tmp_path / "base.txt").write_text("requests==2.31.0\n")
    (tmp_path / "extra.txt").write_text("click==8.1.7\n")
    (tmp_path / "with space.txt").write_text("flask==3.0.0\n")
    names = {d.name for d in parse_project(tmp_path)[1]}
    assert names == {"requests", "click", "flask"}


def test_requirements_include_cycle_terminates(tmp_path):
    (tmp_path / "requirements.txt").write_text("-r a.txt\nflask\n")
    (tmp_path / "a.txt").write_text("-r requirements.txt\nclick==8.1.7\n")
    names = {d.name for d in parse_project(tmp_path)[1]}
    assert names == {"flask", "click"}  # cycle guarded, no infinite recursion
