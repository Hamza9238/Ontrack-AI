"""Dependency manifest parsers across common ecosystems."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib

from ontrack.domain.discovery import DependencyInfo

_PEP508_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$")


def _parse_pep508(spec: str) -> tuple[str, str] | None:
    cleaned = spec.split(";")[0].split("#")[0].strip()
    if not cleaned or cleaned.startswith("-"):
        return None
    match = _PEP508_RE.match(cleaned)
    if not match:
        return None
    name = match.group(1).lower()
    version = match.group(2).strip() or "*"
    return name, version


def parse_pyproject_toml(path: Path, rel_path: str) -> list[DependencyInfo]:
    """Parse PEP 621 and Poetry dependencies from pyproject.toml."""
    deps: list[DependencyInfo] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return deps

    project = data.get("project", {})
    if isinstance(project, dict):
        for raw in project.get("dependencies", []) or []:
            if isinstance(raw, str):
                parsed = _parse_pep508(raw)
                if parsed:
                    deps.append(
                        DependencyInfo(
                            name=parsed[0],
                            version_spec=parsed[1],
                            ecosystem="python",
                            source_file=rel_path,
                            is_dev=False,
                        )
                    )
        opt = project.get("optional-dependencies", {})
        if isinstance(opt, dict):
            for group_name, entries in opt.items():
                is_dev = group_name.lower() in {"dev", "test", "testing", "lint", "docs"}
                for raw in entries or []:
                    if isinstance(raw, str):
                        parsed = _parse_pep508(raw)
                        if parsed:
                            deps.append(
                                DependencyInfo(
                                    name=parsed[0],
                                    version_spec=parsed[1],
                                    ecosystem="python",
                                    source_file=rel_path,
                                    is_dev=is_dev,
                                )
                            )

    poetry = data.get("tool", {}).get("poetry", {})
    if isinstance(poetry, dict):
        for pkg, spec in (poetry.get("dependencies", {}) or {}).items():
            if pkg.lower() == "python":
                continue
            ver = spec if isinstance(spec, str) else str(spec.get("version", "*")) if isinstance(spec, dict) else "*"
            deps.append(
                DependencyInfo(
                    name=pkg.lower(),
                    version_spec=ver,
                    ecosystem="python",
                    source_file=rel_path,
                    is_dev=False,
                )
            )
        for pkg, spec in (poetry.get("dev-dependencies", {}) or {}).items():
            ver = spec if isinstance(spec, str) else "*"
            deps.append(
                DependencyInfo(
                    name=pkg.lower(),
                    version_spec=ver,
                    ecosystem="python",
                    source_file=rel_path,
                    is_dev=True,
                )
            )

    return deps


def parse_requirements_txt(path: Path, rel_path: str) -> list[DependencyInfo]:
    """Parse pip requirements files."""
    deps: list[DependencyInfo] = []
    is_dev = any(tok in path.name.lower() for tok in ("dev", "test", "lint"))
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return deps

    for line in lines:
        parsed = _parse_pep508(line)
        if parsed:
            deps.append(
                DependencyInfo(
                    name=parsed[0],
                    version_spec=parsed[1],
                    ecosystem="python",
                    source_file=rel_path,
                    is_dev=is_dev,
                )
            )
    return deps


def parse_package_json(path: Path, rel_path: str) -> list[DependencyInfo]:
    """Parse Node.js package.json dependencies."""
    deps: list[DependencyInfo] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return deps

    if not isinstance(data, dict):
        return deps

    for section, is_dev in (("dependencies", False), ("devDependencies", True)):
        block = data.get(section, {})
        if isinstance(block, dict):
            for name, ver in block.items():
                deps.append(
                    DependencyInfo(
                        name=str(name).lower(),
                        version_spec=str(ver),
                        ecosystem="node",
                        source_file=rel_path,
                        is_dev=is_dev,
                    )
                )
    return deps


def parse_go_mod(path: Path, rel_path: str) -> list[DependencyInfo]:
    """Parse Go go.mod require entries."""
    deps: list[DependencyInfo] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return deps

    in_require = False
    for raw in lines:
        line = raw.split("//")[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require "):
            line = line[len("require ") :].strip()
            parts = line.split()
            if len(parts) >= 2:
                deps.append(
                    DependencyInfo(
                        name=parts[0],
                        version_spec=parts[1],
                        ecosystem="go",
                        source_file=rel_path,
                    )
                )
        elif in_require:
            parts = line.split()
            if len(parts) >= 2:
                deps.append(
                    DependencyInfo(
                        name=parts[0],
                        version_spec=parts[1],
                        ecosystem="go",
                        source_file=rel_path,
                    )
                )
    return deps


def parse_cargo_toml(path: Path, rel_path: str) -> list[DependencyInfo]:
    """Parse Rust Cargo.toml dependencies."""
    deps: list[DependencyInfo] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return deps

    for section, is_dev in (("dependencies", False), ("dev-dependencies", True)):
        block = data.get(section, {})
        if isinstance(block, dict):
            for name, spec in block.items():
                ver = spec if isinstance(spec, str) else str(spec.get("version", "*")) if isinstance(spec, dict) else "*"
                deps.append(
                    DependencyInfo(
                        name=name.lower(),
                        version_spec=ver,
                        ecosystem="rust",
                        source_file=rel_path,
                        is_dev=is_dev,
                    )
                )
    return deps


def parse_dockerfile_base_images(path: Path, rel_path: str) -> list[DependencyInfo]:
    """Extract base container images declared via FROM instructions."""
    deps: list[DependencyInfo] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return deps

    for raw in lines:
        stripped = raw.strip()
        if stripped.upper().startswith("FROM "):
            tokens = stripped.split()
            if len(tokens) >= 2:
                image_token = tokens[1]
                if image_token.startswith("--platform=") and len(tokens) >= 3:
                    image_token = tokens[2]
                if ":" in image_token:
                    img, tag = image_token.split(":", 1)
                else:
                    img, tag = image_token, "latest (implicit)"
                deps.append(
                    DependencyInfo(
                        name=img,
                        version_spec=tag,
                        ecosystem="docker",
                        source_file=rel_path,
                    )
                )
    return deps


def collect_dependencies(root: Path, rel_files: list[str]) -> list[DependencyInfo]:
    """Parse all supported dependency manifests found in the project."""
    all_deps: list[DependencyInfo] = []
    for rel in rel_files:
        path = root / rel
        name_lower = path.name.lower()
        if name_lower == "pyproject.toml":
            all_deps.extend(parse_pyproject_toml(path, rel))
        elif name_lower.startswith("requirements") and name_lower.endswith(".txt"):
            all_deps.extend(parse_requirements_txt(path, rel))
        elif name_lower == "package.json":
            all_deps.extend(parse_package_json(path, rel))
        elif name_lower == "go.mod":
            all_deps.extend(parse_go_mod(path, rel))
        elif name_lower == "cargo.toml":
            all_deps.extend(parse_cargo_toml(path, rel))
        elif name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
            all_deps.extend(parse_dockerfile_base_images(path, rel))
    return all_deps
