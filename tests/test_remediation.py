"""Phase 10 tests: patch generation, human approval gates, QA regression rollback, and re-verification."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil

from ontrack.domain.models import Finding
from ontrack.remediation.engine import RemediationEngine
from ontrack.remediation.models import (
    ApprovalStatus,
    FileEditOp,
    GeneratedPatch,
    PatchApprovalRecord,
    PatchVerificationStatus,
)
from ontrack.remediation.patcher import PatchGenerator

BENCHMARK_DIR = Path(__file__).resolve().parents[1] / "benchmarks" / "vulnerable_shop"


def _snapshot_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            rel = p.relative_to(root).as_posix()
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


def test_dry_run_and_missing_approver_never_modify_disk(tmp_path: Path) -> None:
    shop = tmp_path / "shop"
    shutil.copytree(BENCHMARK_DIR, shop)
    before_hashes = _snapshot_tree(shop)

    engine = RemediationEngine()
    plan_report = engine.plan_patches(shop)

    assert plan_report.dry_run is True
    assert plan_report.patches_proposed == 11
    assert plan_report.patches_approved == 0
    assert plan_report.net_findings_resolved == 0
    assert all(o.status == PatchVerificationStatus.AWAITING_APPROVAL for o in plan_report.outcomes)
    assert all(o.approval.status == ApprovalStatus.PENDING for o in plan_report.outcomes)
    assert all(
        p.edits and "--- a/" in p.edits[0].unified_diff and "+++ b/" in p.edits[0].unified_diff
        for p in plan_report.patches
    )
    assert _snapshot_tree(shop) == before_hashes

    # Calling run_session(dry_run=False) WITHOUT an approver or allowlist must stay strictly dry-run
    safe_report = engine.run_session(shop, dry_run=False)
    assert safe_report.dry_run is True
    assert _snapshot_tree(shop) == before_hashes


def test_selective_human_approval_gate_applies_only_approved_rules(tmp_path: Path) -> None:
    shop = tmp_path / "shop"
    shutil.copytree(BENCHMARK_DIR, shop)
    dockerfile_before = (shop / "Dockerfile").read_bytes()

    engine = RemediationEngine()
    report = engine.run_session(
        shop,
        approved_rules={"SEC-004"},
        reviewer="alice-secops",
    )

    assert report.dry_run is False
    assert report.patches_approved == 1
    assert report.patches_verified_fixed == 1
    assert report.patches_rejected == report.patches_proposed - 1
    assert report.patch_success_rate_pct == 100.0

    sec_out = next(o for o in report.outcomes if o.rule_id == "SEC-004")
    assert sec_out.status == PatchVerificationStatus.VERIFIED_FIXED
    assert sec_out.approval.status == ApprovalStatus.APPROVED
    assert sec_out.approval.reviewer == "alice-secops"
    assert sec_out.security_reverified is True
    assert sec_out.finding_resolved is True

    # Unapproved patches must not have touched unrelated files
    assert (shop / "Dockerfile").read_bytes() == dockerfile_before
    assert 'os.environ.get("SECRET_KEY"' in (shop / "app" / "auth.py").read_text(encoding="utf-8")


def test_end_to_end_remediation_on_vulnerable_shop_benchmark(tmp_path: Path) -> None:
    shop = tmp_path / "shop"
    shutil.copytree(BENCHMARK_DIR, shop)

    engine = RemediationEngine()
    report = engine.run_session(
        shop,
        approve_all=True,
        reviewer="release-lead",
    )

    assert report.dry_run is False
    assert report.findings_before == 16
    assert report.findings_after == 5
    assert report.net_findings_resolved == 11
    assert report.patches_proposed == 11
    assert report.patches_approved == 11
    assert report.patches_verified_fixed == 11
    assert report.patches_rolled_back == 0
    assert report.patches_incomplete == 0
    assert report.patch_success_rate_pct == 100.0

    verified_rules = {
        o.rule_id for o in report.outcomes if o.status == PatchVerificationStatus.VERIFIED_FIXED
    }
    assert verified_rules == {
        "SEC-004",
        "SEC-005",
        "AUTH-001",
        "AUTH-002",
        "API-001",
        "INFRA-001",
        "INFRA-002",
        "INFRA-003",
        "INFRA-004",
        "CICD-002",
        "OBS-001",
    }

    # Verify concrete fixes on disk
    auth_src = (shop / "app" / "auth.py").read_text(encoding="utf-8")
    assert "pbkdf2_hmac" in auth_src
    assert 'algorithms=["HS256"]' in auth_src
    assert 'os.environ.get("SECRET_KEY"' in auth_src

    docker_src = (shop / "Dockerfile").read_text(encoding="utf-8")
    assert "USER appuser" in docker_src
    assert "HEALTHCHECK" in docker_src
    assert "python:3.13-slim" in docker_src


def test_qa_regression_triggers_automatic_rollback(tmp_path: Path) -> None:
    proj = tmp_path / "reg_proj"
    (proj / "app").mkdir(parents=True)
    (proj / "tests").mkdir(parents=True)

    (proj / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\npythonpath = ["."]\n',
        encoding="utf-8",
    )
    (proj / "app" / "__init__.py").write_text("", encoding="utf-8")
    auth_file = proj / "app" / "auth.py"
    auth_file.write_text(
        "import hashlib\n\n"
        "def hash_password(password: str) -> str:\n"
        '    return hashlib.md5(password.encode("utf-8")).hexdigest()\n',
        encoding="utf-8",
    )
    (proj / "tests" / "test_auth.py").write_text(
        "import hashlib\n"
        "from app.auth import hash_password\n\n"
        "def test_legacy_md5_contract():\n"
        '    assert hash_password("secret") == hashlib.md5(b"secret").hexdigest()\n',
        encoding="utf-8",
    )
    original_bytes = auth_file.read_bytes()

    engine = RemediationEngine()
    report = engine.run_session(proj, approve_all=True, run_regression_tests=True)

    assert report.patches_approved == 1
    assert report.patches_verified_fixed == 0
    assert report.patches_rolled_back == 1
    assert report.patch_success_rate_pct == 0.0

    out = report.outcomes[0]
    assert out.rule_id == "AUTH-001"
    assert out.status == PatchVerificationStatus.REGRESSION_ROLLED_BACK
    assert out.regression_tests_run is True
    assert out.regression_detected is True
    assert out.rolled_back is True
    assert any("test_legacy_md5_contract" in name for name in out.newly_failing_tests)

    # Exact byte-for-byte rollback must be preserved
    assert auth_file.read_bytes() == original_bytes


def test_incomplete_fix_triggers_reverification_rollback(tmp_path: Path) -> None:
    proj = tmp_path / "incomplete_proj"
    (proj / "app").mkdir(parents=True)
    settings_file = proj / "app" / "settings.py"
    settings_file.write_text(
        'SECRET_KEY = "prod_hardcoded_secret_token_9999999"\n',
        encoding="utf-8",
    )
    original_bytes = settings_file.read_bytes()

    class _IneffectivePatcher(PatchGenerator):
        def generate_for_finding(
            self,
            project_root: Path,
            finding: Finding,
            patch_id: str,
        ) -> GeneratedPatch | None:
            if finding.rule_id != "SEC-004":
                return None
            orig = settings_file.read_text(encoding="utf-8")
            patched = orig + "# comment that does not remove the hardcoded secret\n"
            return GeneratedPatch(
                patch_id=patch_id,
                finding_id=finding.finding_id,
                rule_id=finding.rule_id,
                layer=finding.layer,
                severity=finding.severity,
                title="Ineffective test patch",
                summary="Adds comment only.",
                edits=[
                    FileEditOp(
                        file_path="app/settings.py",
                        original_content=orig,
                        patched_content=patched,
                        before_sha256="a",
                        after_sha256="b",
                        unified_diff="--- a/app/settings.py\n+++ b/app/settings.py\n",
                    )
                ],
            )

    engine = RemediationEngine(patcher=_IneffectivePatcher())
    report = engine.run_session(proj, approve_all=True, run_regression_tests=False)

    assert report.patches_approved == 1
    assert report.patches_verified_fixed == 0
    assert report.patches_incomplete == 1
    assert report.patch_success_rate_pct == 0.0

    out = report.outcomes[0]
    assert out.status == PatchVerificationStatus.FIX_INCOMPLETE
    assert out.security_reverified is True
    assert out.finding_resolved is False
    assert out.rolled_back is True
    assert settings_file.read_bytes() == original_bytes


def test_custom_approver_callback_and_extended_phase_rules(tmp_path: Path) -> None:
    proj = tmp_path / "ext_proj"
    (proj / "app").mkdir(parents=True)
    (proj / "requirements.txt").write_text("redis==5.0.0\nrequests==2.32.3\nPyYAML==6.0.2\n", encoding="utf-8")
    (proj / "app" / "service.py").write_text(
        "import requests\n"
        "import yaml\n\n"
        "def load_cfg(raw: str):\n"
        "    return yaml.load(raw)\n\n"
        "def fetch_remote(url: str):\n"
        "    return requests.get(url, verify=False)\n\n"
        "def cache_item(redis_client, val: str):\n"
        '    redis_client.set("item:1", val)\n',
        encoding="utf-8",
    )

    seen_patch_ids: list[str] = []

    def _callback(patch: GeneratedPatch) -> PatchApprovalRecord:
        seen_patch_ids.append(patch.patch_id)
        approved = patch.rule_id in {"SAST-001", "CACHE-001"}
        return PatchApprovalRecord(
            patch_id=patch.patch_id,
            finding_id=patch.finding_id,
            rule_id=patch.rule_id,
            status=ApprovalStatus.APPROVED if approved else ApprovalStatus.REJECTED,
            reviewer="security-board",
            reason="Board approved" if approved else "Deferred to next sprint",
        )

    engine = RemediationEngine(enable_security=True, enable_performance=True)
    report = engine.run_session(proj, approver=_callback, run_regression_tests=False)

    assert len(seen_patch_ids) >= 3
    assert report.patches_approved == 2
    assert report.patches_verified_fixed == 2
    assert report.patches_rejected >= 1
    assert report.patch_success_rate_pct == 100.0

    src = (proj / "app" / "service.py").read_text(encoding="utf-8")
    assert "yaml.safe_load(" in src
    assert 'redis_client.set("item:1", val, ex=300)' in src
    # SAST-002 (verify=False) was rejected by the human callback so it must remain unchanged
    assert "verify=False" in src
