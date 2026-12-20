"""Tests for Central Orchestrator planning, honest status verdicts, and release decisions."""

from pathlib import Path

from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus, ReadinessVerdict
from ontrack.orchestrator.engine import run_audit


def test_python_library_marks_frontend_and_cache_not_applicable(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Clean Library\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "cleanlib"\ndependencies = ["pydantic>=2.0"]\n',
        encoding="utf-8",
    )
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(
        "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
        encoding="utf-8",
    )
    pkg = tmp_path / "cleanlib"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("from .core import greet\n", encoding="utf-8")
    (pkg / "core.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_core.py").write_text("def test_greet():\n    assert True\n", encoding="utf-8")

    report = run_audit(tmp_path)
    by_layer = {la.layer: la for la in report.layer_assessments}

    assert len(report.layer_assessments) == 14
    assert by_layer[EngineeringLayer.FRONTEND].status == LayerStatus.NOT_APPLICABLE
    assert by_layer[EngineeringLayer.APIS_BACKEND].status == LayerStatus.NOT_APPLICABLE
    assert by_layer[EngineeringLayer.CACHING_CDN].status == LayerStatus.NOT_APPLICABLE
    assert by_layer[EngineeringLayer.SCALING].status == LayerStatus.NOT_APPLICABLE

    # Honest reporting: static checks alone must NOT mark Security or Testing as full PASS
    assert by_layer[EngineeringLayer.SECURITY].status == LayerStatus.PARTIAL
    assert by_layer[EngineeringLayer.TESTING].status == LayerStatus.PARTIAL
    assert len(report.findings) == 0
    assert report.release_decision.verdict == ReadinessVerdict.NEEDS_VERIFICATION
    assert len(report.release_decision.verification_gaps) > 0
