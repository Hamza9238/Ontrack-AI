"""Tests for Phase 1 Project Discovery & Dependency Engine."""

from pathlib import Path
import zipfile

import pytest

from ontrack.discovery.ingest import open_project_source
from ontrack.discovery.scanner import discover_project
from ontrack.domain.discovery import InputSourceType


def test_discover_local_python_library(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Sample Lib\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "sample"\ndependencies = ["pydantic>=2.0", "httpx>=0.27"]\n',
        encoding="utf-8",
    )
    pkg = tmp_path / "sample"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_sample.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")

    report = discover_project(tmp_path)
    profile = report.profile

    assert profile.source_type == InputSourceType.LOCAL_DIRECTORY
    assert profile.primary_language == "Python"
    assert profile.has_frontend is False
    assert profile.has_backend_api is False
    assert profile.has_tests is True
    assert profile.has_docs is True
    dep_names = {d.name for d in profile.dependencies}
    assert {"pydantic", "httpx"}.issubset(dep_names)


def test_discover_zip_archive(tmp_path: Path) -> None:
    zip_path = tmp_path / "mini_web.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("mini_web/package.json", '{"dependencies": {"react": "^18.0.0", "next": "^14.0.0"}}')
        zf.writestr("mini_web/src/App.tsx", "export function App() { return <main>Hello</main>; }\n")

    report = discover_project(zip_path)
    assert report.profile.source_type == InputSourceType.ZIP_ARCHIVE
    assert report.profile.has_frontend is True
    fw_names = {fw.name for fw in report.profile.frameworks}
    assert "React" in fw_names
    assert "Next.js" in fw_names


def test_zip_slip_archive_rejected(tmp_path: Path) -> None:
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", "pwned")

    with pytest.raises(ValueError, match="Unsafe path"):
        with open_project_source(evil_zip):
            pass
