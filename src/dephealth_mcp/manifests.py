"""Detect and parse dependency manifests into a common shape.

Ecosystem names follow the OSV.dev schema ("npm", "PyPI", "Go",
"crates.io") so parsed dependencies can be fed straight into OSV queries.
"""

from __future__ import annotations

import json
import re
import shlex
import tomllib
from dataclasses import dataclass
from pathlib import Path

# manifest filename -> (ecosystem, parser attr)
MANIFEST_FILES = {
    "package.json": "npm",
    "requirements.txt": "PyPI",
    "pyproject.toml": "PyPI",
    "go.mod": "Go",
    "Cargo.toml": "crates.io",
}


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str | None  # None = unpinned; excluded from version queries
    approximate: bool  # True when version is the floor of a range (^, >=, ~)
    source: str  # manifest filename it came from


def _normalize_pypi(name: str) -> str:
    # PEP 503: case-insensitive, runs of -_. collapse to a single dash
    return re.sub(r"[-_.]+", "-", name).lower()


def _floor_of_spec(spec: str) -> tuple[str | None, bool]:
    """Extract a usable version from a specifier string.

    Returns (version, approximate). Exact pins are not approximate;
    range floors (^1.2.3, >=1.2, ~=1.2) are.
    """
    spec = spec.strip()
    if not spec or spec in ("*", "latest"):
        return None, False
    m = re.match(r"^(==|=)?\s*v?(\d+(?:\.\d+){0,3}(?:[-.+][0-9A-Za-z.-]+)?)$", spec)
    if m:
        return m.group(2), False
    m = re.match(r"^[\^~]|>=|~=|^>", spec)
    if m:
        vm = re.search(r"v?(\d+(?:\.\d+){0,3}(?:[-.+][0-9A-Za-z.-]+)?)", spec)
        if vm:
            return vm.group(1), True
    return None, False


def _parse_package_json(path: Path) -> list[Dependency]:
    data = json.loads(path.read_text())
    deps: list[Dependency] = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str) or spec.startswith(
                ("git", "file:", "link:", "workspace:", "http")
            ):
                continue
            version, approx = _floor_of_spec(spec)
            deps.append(Dependency("npm", name, version, approx, path.name))
    return deps


_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([<>=~!].*)?$")
_REQ_INCLUDE = re.compile(r"^(?:-r|--requirement(?:[=\s]|$))")


def _include_target(line: str) -> str | None:
    """Resolve the file a pip ``-r`` / ``--requirement`` line includes.

    pip shlex-parses requirement lines, so the path may be the next token,
    glued on with ``=``, or attached to the short flag (``-rfoo``).
    """
    try:
        tokens = shlex.split(line)
    except ValueError:
        return None
    head = tokens[0]
    if head in ("-r", "--requirement"):
        return tokens[1] if len(tokens) > 1 else None
    if "=" in head:
        return head.split("=", 1)[1] or None
    return head[2:] or None


def _parse_requirements_txt(path: Path, _seen: set[Path] | None = None) -> list[Dependency]:
    seen = _seen if _seen is not None else set()
    if not path.is_file() or path.resolve() in seen:
        return []  # missing file or an -r include cycle
    seen.add(path.resolve())
    deps: list[Dependency] = []
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if _REQ_INCLUDE.match(line):  # -r base.txt pulls in a sibling file
            target = _include_target(line)
            if target:
                deps.extend(_parse_requirements_txt(path.parent / target, seen))
            continue
        if line.startswith("-"):
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name = _normalize_pypi(m.group(1))
        version, approx = (None, False)
        if m.group(3):
            first = m.group(3).split(",", 1)[0]
            version, approx = _floor_of_spec(first)
        deps.append(Dependency("PyPI", name, version, approx, path.name))
    return deps


def _parse_pyproject_toml(path: Path) -> list[Dependency]:
    data = tomllib.loads(path.read_text())
    specs: list[str] = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("dependency-groups", {}).values():
        specs.extend(s for s in group if isinstance(s, str))
    for extra in data.get("project", {}).get("optional-dependencies", {}).values():
        specs.extend(extra)
    deps: list[Dependency] = []
    for spec in specs:
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$", spec)
        if not m:
            continue
        name = _normalize_pypi(m.group(1))
        rest = m.group(3).split(";", 1)[0]  # drop environment markers
        version, approx = _floor_of_spec(rest.split(",", 1)[0]) if rest else (None, False)
        deps.append(Dependency("PyPI", name, version, approx, path.name))

    # Poetry ([tool.poetry.dependencies]) predates PEP 621 and keys deps by
    # name, like Cargo; the "python" entry is the interpreter, not a package.
    poetry = data.get("tool", {}).get("poetry", {})
    sections = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    sections += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for section in sections:
        for name, spec in section.items():
            if name.lower() == "python":
                continue
            # spec is a string, an inline table, or a list of tables
            # (multi-constraint deps); reduce each form to a version string.
            for constraint in spec if isinstance(spec, list) else [spec]:
                if isinstance(constraint, dict):
                    constraint = constraint.get("version")
                if not isinstance(constraint, str):
                    continue
                version, approx = _floor_of_spec(constraint)
                deps.append(
                    Dependency("PyPI", _normalize_pypi(name), version, approx, path.name)
                )
    return deps


_GO_REQ = re.compile(r"^\s*([\w./-]+)\s+v(\S+?)(?:\s*//.*)?$")


def _parse_go_mod(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    in_block = False
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        candidate = line[len("require ") :] if line.startswith("require ") else line
        if in_block or line.startswith("require "):
            m = _GO_REQ.match(candidate)
            if m and "indirect" not in raw:
                # OSV expects Go versions without the leading "v"
                deps.append(Dependency("Go", m.group(1), m.group(2), False, path.name))
    return deps


def _parse_cargo_toml(path: Path) -> list[Dependency]:
    data = tomllib.loads(path.read_text())
    deps: list[Dependency] = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, spec in data.get(section, {}).items():
            if isinstance(spec, dict):
                spec = spec.get("version")
            if not isinstance(spec, str):
                continue
            version, approx = _floor_of_spec(spec)
            if version and not approx and re.match(r"^\d", spec.strip()):
                approx = True  # bare "1.2.3" in Cargo means caret range
            deps.append(Dependency("crates.io", name, version, approx, path.name))
    return deps


_PARSERS = {
    "package.json": _parse_package_json,
    "requirements.txt": _parse_requirements_txt,
    "pyproject.toml": _parse_pyproject_toml,
    "go.mod": _parse_go_mod,
    "Cargo.toml": _parse_cargo_toml,
}


def parse_project(root: Path) -> tuple[list[str], list[Dependency]]:
    """Parse all recognized manifests directly under ``root``.

    Returns (manifest filenames found, deduplicated dependencies).
    """
    found: list[str] = []
    deps: dict[tuple[str, str], Dependency] = {}
    for filename, parser in _PARSERS.items():
        path = root / filename
        if not path.is_file():
            continue
        found.append(filename)
        for dep in parser(path):
            key = (dep.ecosystem, dep.name)
            # prefer a pinned version over an unpinned duplicate
            if key not in deps or (deps[key].version is None and dep.version):
                deps[key] = dep
    return found, list(deps.values())
