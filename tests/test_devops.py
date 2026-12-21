"""Tests for Phase 7 Infrastructure & DevOps Engine (Hosting, IaC, Env, Rollback, Cloud, CI/CD, Git Governance)."""

from __future__ import annotations

from pathlib import Path
import subprocess

from fastapi import FastAPI

from ontrack.devops.cicd import CicdGovernanceAuditor
from ontrack.devops.infra import (
    CloudConfigInspector,
    DeploymentRollbackVerifier,
    InfraDeploymentAuditor,
)
from ontrack.devops.models import CloudSnapshot, GitHubGovernanceSnapshot
from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus
from ontrack.orchestrator.engine import AuditOrchestrator

BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_infra_auditor_catches_dockerignore_add_url_env_k8s_terraform_and_rollback(tmp_path: Path) -> None:
    proj = tmp_path / "infra_flawed"
    (proj / "k8s").mkdir(parents=True)
    (proj / "Dockerfile").write_text(
        "FROM python:3.13-slim\nADD https://example.com/app.tar.gz /app/\n",
        encoding="utf-8",
    )
    (proj / "app.py").write_text(
        "import os\nSTRIPE_SECRET = os.environ['STRIPE_SECRET_KEY']\nDB_URL = os.getenv('PRIMARY_DB_URL')\n",
        encoding="utf-8",
    )
    (proj / ".env.example").write_text("PRIMARY_DB_URL=postgres://...\n", encoding="utf-8")
    (proj / "k8s" / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
        "      containers:\n        - name: api\n          image: app:1.0\n",
        encoding="utf-8",
    )
    (proj / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")

    res = InfraDeploymentAuditor().audit(proj)
    rules = {i.rule_id for i in res.issues}

    assert {"INFRA-006", "INFRA-007", "INFRA-008", "INFRA-009", "INFRA-010", "INFRA-011", "INFRA-012"}.issubset(rules)
    assert "STRIPE_SECRET_KEY" in res.env_audit.undocumented_vars
    assert "PRIMARY_DB_URL" not in res.env_audit.undocumented_vars
    assert res.cloud.connected is False


def test_rollback_verifier_simulates_restarts_and_checks_health() -> None:
    res = DeploymentRollbackVerifier().verify(BENCHMARK_DIR)
    assert res.restart_simulation_executed is True
    assert res.restart_cycles_passed == 2
    assert res.health_endpoint == "/health"

    # App with no health endpoint triggers INFRA-013
    no_health_app = FastAPI()

    @no_health_app.get("/other")
    def other() -> dict:
        return {"ok": True}

    ran, cycles_ok, ep, issues = DeploymentRollbackVerifier().simulate_restarts_asgi(no_health_app)
    assert ran is True
    assert cycles_ok == 0
    assert ep is None
    assert any(i.rule_id == "INFRA-013" for i in issues)


def test_cloud_inspector_honest_when_disconnected_and_flags_misconfigurations() -> None:
    unconn = CloudConfigInspector().inspect(None)
    assert unconn.connected is False
    assert unconn.skip_reason is not None

    flawed = CloudSnapshot(
        provider="aws",
        iam_wildcard_policies=["app-role-admin"],
        public_storage_buckets=["uploads-public-prod"],
        unencrypted_databases=["orders-rds"],
        multi_az_enabled=False,
        automated_backups_enabled=False,
        secret_manager_used=False,
    )
    res = CloudConfigInspector().inspect(flawed)
    rules = {i.rule_id for i in res.issues}
    assert res.connected is True
    assert {"CLOUD-001", "CLOUD-002", "CLOUD-003", "CLOUD-004"}.issubset(rules)


def test_cicd_auditor_catches_unpinned_action_perms_injection_lockfile_approval_and_branch_prot(tmp_path: Path) -> None:
    proj = tmp_path / "cicd_flawed"
    wf_dir = proj / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (proj / "requirements.txt").write_text("fastapi>=0.115.0\n", encoding="utf-8")
    (wf_dir / "release.yml").write_text(
        "name: Release\n"
        "on: [issues]\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  deploy:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@main\n"
        "      - run: echo \"${{ github.event.issue.title }}\"\n",
        encoding="utf-8",
    )

    weak_gov = GitHubGovernanceSnapshot(
        repository="org/app",
        branch_protection_enabled=False,
        require_pull_request_reviews=False,
        require_status_checks=False,
        allow_force_pushes=True,
    )
    res = CicdGovernanceAuditor().audit(proj, github_snapshot=weak_gov)
    rules = {i.rule_id for i in res.issues}

    assert res.external_governance_verified is True
    assert {"CICD-003", "CICD-004", "CICD-005", "CICD-006", "CICD-007", "CICD-010"}.issubset(rules)


def test_cicd_auditor_detects_deleted_env_file_in_git_history(tmp_path: Path) -> None:
    repo = tmp_path / "git_hist_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True, capture_output=True)

    (repo / ".env").write_text("SECRET=leaked\n", encoding="utf-8")
    subprocess.run(["git", "add", ".env"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "oops"], cwd=str(repo), check=True, capture_output=True)

    # Delete .env in a later commit — it still lingers in Git history!
    (repo / ".env").unlink()
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "remove env"], cwd=str(repo), check=True, capture_output=True)

    hygiene, issues = CicdGovernanceAuditor().audit_git_hygiene(repo)
    assert hygiene.is_git_repo is True
    assert ".env" in hygiene.sensitive_files_in_history
    assert any(i.rule_id == "CICD-008" for i in issues)


def test_orchestrator_phase7_honest_without_external_and_upgrades_with_clean_snapshots(tmp_path: Path) -> None:
    proj = tmp_path / "clean_devops_app"
    (proj / "app").mkdir(parents=True)
    (proj / ".github" / "workflows").mkdir(parents=True)
    (proj / "README.md").write_text("# Clean DevOps App\nRollback via `kubectl rollout undo`.\n", encoding="utf-8")
    (proj / ".dockerignore").write_text(".git\n.env*\n", encoding="utf-8")
    (proj / ".env.example").write_text("APP_MODE=prod\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
    (proj / "uv.lock").write_text("# lockfile\n", encoding="utf-8")
    (proj / "Dockerfile").write_text(
        "FROM python:3.13-slim\n"
        "USER appuser\n"
        "HEALTHCHECK CMD curl -f http://localhost:8000/health || exit 1\n"
        "CMD [\"uvicorn\", \"app.main:app\"]\n",
        encoding="utf-8",
    )
    (proj / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\n"
        "on: [push]\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - run: pytest\n"
        "  deploy:\n"
        "    needs: [test]\n"
        "    environment: production\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo 'deploy with rollback support'\n",
        encoding="utf-8",
    )
    (proj / "app" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "app" / "main.py").write_text(
        "import os\n"
        "from fastapi import FastAPI\n"
        "MODE = os.getenv('APP_MODE', 'prod')\n"
        "app = FastAPI()\n"
        "@app.get('/health')\n"
        "def health() -> dict:\n"
        "    return {'ok': True, 'mode': MODE}\n",
        encoding="utf-8",
    )

    # 1. Without cloud/GitHub snapshots, Layers 7 & 8 must stay PARTIAL (external integration unverified!)
    rep_local = AuditOrchestrator(enable_devops=True).audit_workspace_path(proj)
    by_local = {la.layer: la for la in rep_local.layer_assessments}
    assert by_local[EngineeringLayer.HOSTING_CLOUD].status == LayerStatus.PARTIAL
    assert by_local[EngineeringLayer.CICD_VERSION_CONTROL].status == LayerStatus.PARTIAL

    # 2. With authorized clean read-only CloudSnapshot & GitHubGovernanceSnapshot, both upgrade to PASS!
    rep_full = AuditOrchestrator(
        enable_devops=True,
        cloud_snapshot=CloudSnapshot(provider="aws", account_id="123456789012", region="us-east-1"),
        github_snapshot=GitHubGovernanceSnapshot(repository="org/clean_devops_app"),
    ).audit_workspace_path(proj)
    by_full = {la.layer: la for la in rep_full.layer_assessments}
    assert by_full[EngineeringLayer.HOSTING_CLOUD].status == LayerStatus.PASS
    assert by_full[EngineeringLayer.CICD_VERSION_CONTROL].status == LayerStatus.PASS
