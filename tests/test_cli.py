"""CLI integration tests for Typer commands."""

from pathlib import Path
from typer.testing import CliRunner

from ontrack.cli import app

runner = CliRunner()
BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_cli_layers_command() -> None:
    result = runner.invoke(app, ["layers"])
    assert result.exit_code == 0
    assert "System Design" in result.stdout
    assert "Scaling" in result.stdout


def test_cli_discover_and_plan_commands() -> None:
    disc = runner.invoke(app, ["discover", str(BENCHMARK_DIR)])
    assert disc.exit_code == 0
    assert "vulnerable_shop" in disc.stdout
    assert "FastAPI" in disc.stdout

    plan = runner.invoke(app, ["plan", str(BENCHMARK_DIR)])
    assert plan.exit_code == 0
    assert "Central Orchestrator Execution Plan" in plan.stdout


def test_cli_audit_exports_json_and_markdown(tmp_path: Path) -> None:
    json_file = tmp_path / "report.json"
    md_file = tmp_path / "report.md"

    result = runner.invoke(
        app,
        [
            "audit",
            str(BENCHMARK_DIR),
            "--json",
            str(json_file),
            "--markdown",
            str(md_file),
        ],
    )
    assert result.exit_code == 0
    assert "BLOCKED" in result.stdout
    assert json_file.exists()
    assert md_file.exists()
    assert "Deterministic Evidence Store" in md_file.read_text(encoding="utf-8")


def test_cli_benchmark_command() -> None:
    result = runner.invoke(app, ["benchmark", str(BENCHMARK_DIR)])
    assert result.exit_code == 0
    assert "100.0%" in result.stdout
    assert "YES" in result.stdout


def test_cli_sandbox_check_and_plan_with_sandbox() -> None:
    check_res = runner.invoke(app, ["sandbox", "check"], env={"COLUMNS": "160"})
    assert check_res.exit_code == 0
    assert "Docker Sandbox Preflight" in check_res.stdout

    plan_res = runner.invoke(
        app, ["plan", str(BENCHMARK_DIR), "--sandbox"], env={"COLUMNS": "180"}
    )
    assert plan_res.exit_code == 0
    assert "Phase 2" in plan_res.stdout
    assert "Docker sandbox checks" in plan_res.stdout
    assert "infra.sandbox_docker_build" in plan_res.stdout


def test_cli_phase3_test_commands(tmp_path: Path) -> None:
    api_res = runner.invoke(
        app, ["test", "api", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert api_res.exit_code == 0
    assert "API Testing Report" in api_res.stdout
    assert "/admin/users" in api_res.stdout

    # Test suite + baseline save + regression diff
    mini = tmp_path / "mini_proj"
    (mini / "tests").mkdir(parents=True)
    (mini / "tests" / "test_ok.py").write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"

    suite_res = runner.invoke(
        app,
        ["test", "suite", str(mini), "--no-coverage", "--save-baseline", str(baseline_file)],
        env={"COLUMNS": "160"},
    )
    assert suite_res.exit_code == 0
    assert baseline_file.exists()

    reg_res = runner.invoke(
        app,
        ["test", "regression", str(baseline_file), str(mini), "--no-coverage"],
        env={"COLUMNS": "160"},
    )
    assert reg_res.exit_code == 0
    assert "NO REGRESSIONS" in reg_res.stdout


def test_cli_phase4_security_commands() -> None:
    scan_res = runner.invoke(
        app, ["security", "scan", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert scan_res.exit_code == 0
    assert "SAST-007" in scan_res.stdout

    dast_res = runner.invoke(
        app, ["security", "dast", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert dast_res.exit_code == 0
    assert "DAST-CORS-001" in dast_res.stdout

    auth_res = runner.invoke(
        app, ["security", "auth", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert auth_res.exit_code == 0
    assert "AUTH-003" in auth_res.stdout


def test_cli_phase5_arch_and_db_commands(tmp_path: Path) -> None:
    mmd_file = tmp_path / "arch.mmd"
    arch_res = runner.invoke(
        app,
        ["arch", "analyze", str(BENCHMARK_DIR), "--mermaid-out", str(mmd_file)],
        env={"COLUMNS": "180"},
    )
    assert arch_res.exit_code == 0
    assert "ARCH-004" in arch_res.stdout
    assert mmd_file.exists()
    assert "flowchart LR" in mmd_file.read_text(encoding="utf-8")

    design_res = runner.invoke(
        app, ["arch", "design", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert design_res.exit_code == 0
    assert "System Design Consistency Report" in design_res.stdout

    db_res = runner.invoke(
        app, ["db", "audit", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert db_res.exit_code == 0
    assert "DB-003" in db_res.stdout
    assert "FULL SCAN" in db_res.stdout


def test_cli_phase6_perf_commands() -> None:
    load_res = runner.invoke(
        app,
        ["perf", "load", str(BENCHMARK_DIR), "--endpoint", "/health", "--concurrency", "2", "--requests", "6"],
        env={"COLUMNS": "180"},
    )
    assert load_res.exit_code == 0
    assert "Performance & Scaling Report" in load_res.stdout
    assert "BASELINE" in load_res.stdout

    cache_res = runner.invoke(
        app,
        ["perf", "cache", str(BENCHMARK_DIR)],
        env={"COLUMNS": "180"},
    )
    assert cache_res.exit_code == 0
    assert "Caching & CDN Report" in cache_res.stdout


def test_cli_phase7_infra_commands() -> None:
    host_res = runner.invoke(
        app, ["infra", "hosting", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert host_res.exit_code == 0
    assert "Hosting & Cloud Audit" in host_res.stdout
    assert "INFRA-006" in host_res.stdout

    cicd_res = runner.invoke(
        app, ["infra", "cicd", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert cicd_res.exit_code == 0
    assert "CI/CD & Version Control Audit" in cicd_res.stdout
    assert "CICD-007" in cicd_res.stdout


def test_cli_phase8_observability_commands() -> None:
    logs_res = runner.invoke(
        app, ["obs", "logs", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert logs_res.exit_code == 0
    assert "Error Tracking & Logs Report" in logs_res.stdout
    assert "OBS-004" in logs_res.stdout

    mon_res = runner.invoke(
        app, ["obs", "monitoring", str(BENCHMARK_DIR)], env={"COLUMNS": "180"}
    )
    assert mon_res.exit_code == 0
    assert "Monitoring, Alerts & Tracing Report" in mon_res.stdout
    assert "MON-002" in mon_res.stdout


def test_cli_phase9_agents_commands(tmp_path: Path) -> None:
    list_res = runner.invoke(app, ["agents", "list"], env={"COLUMNS": "180"})
    assert list_res.exit_code == 0
    assert "Architecture Agent" in list_res.stdout
    assert "Remediation Agent" in list_res.stdout

    json_file = tmp_path / "agents.json"
    mmd_file = tmp_path / "workflow.mmd"
    run_res = runner.invoke(
        app,
        [
            "agents",
            "run",
            str(BENCHMARK_DIR),
            "--json",
            str(json_file),
            "--mermaid-out",
            str(mmd_file),
        ],
        env={"COLUMNS": "180"},
    )
    assert run_res.exit_code == 0
    assert "Multi-Agent Orchestration Summary" in run_res.stdout
    assert "GROUNDED (PASS)" in run_res.stdout
    assert json_file.exists()
    assert mmd_file.exists()


def test_cli_phase10_remediate_commands(tmp_path: Path) -> None:
    import json
    import shutil

    shop = tmp_path / "shop_cli"
    shutil.copytree(BENCHMARK_DIR, shop)
    plan_json = tmp_path / "plan.json"
    apply_json = tmp_path / "apply.json"

    plan_res = runner.invoke(
        app,
        ["remediate", "plan", str(shop), "--show-diffs", "--json", str(plan_json)],
        env={"COLUMNS": "180"},
    )
    assert plan_res.exit_code == 0
    assert "DRY-RUN PREVIEW" in plan_res.stdout
    assert "--- a/" in plan_res.stdout
    assert plan_json.exists()
    plan_data = json.loads(plan_json.read_text(encoding="utf-8"))
    assert plan_data["dry_run"] is True
    assert plan_data["patches_proposed"] == 11

    apply_res = runner.invoke(
        app,
        [
            "remediate",
            "apply",
            str(shop),
            "--approve",
            "SEC-004",
            "--approve",
            "INFRA-001",
            "--json",
            str(apply_json),
        ],
        env={"COLUMNS": "180"},
    )
    assert apply_res.exit_code == 0
    assert "APPROVAL-GATED APPLY" in apply_res.stdout
    assert "VERIFIED_FIXED" in apply_res.stdout
    assert "REJECTED" in apply_res.stdout
    assert apply_json.exists()
    apply_data = json.loads(apply_json.read_text(encoding="utf-8"))
    assert apply_data["patches_approved"] == 2
    assert apply_data["patches_verified_fixed"] == 2
    assert apply_data["patch_success_rate_pct"] == 100.0

    # Test interactive human confirmation prompt (approve first remaining patch, reject rest)
    inter_res = runner.invoke(
        app,
        ["remediate", "apply", str(shop), "--interactive"],
        input="y\n" + "n\n" * 20,
        env={"COLUMNS": "180"},
    )
    assert inter_res.exit_code == 0
    assert "VERIFIED_FIXED" in inter_res.stdout


def test_cli_phase11_web_commands(tmp_path: Path) -> None:
    help_res = runner.invoke(app, ["web", "--help"], env={"COLUMNS": "180"})
    assert help_res.exit_code == 0
    assert "init-db" in help_res.stdout
    assert "serve" in help_res.stdout

    db_url = f"sqlite:///{(tmp_path / 'cli_init.db').as_posix()}"
    init_res = runner.invoke(
        app, ["web", "init-db", "--db-url", db_url], env={"COLUMNS": "180"}
    )
    assert init_res.exit_code == 0
    assert "evidence_records" in init_res.stdout
    assert "ai_interpretations" in init_res.stdout
    assert (tmp_path / "cli_init.db").is_file()


def test_cli_phase12_integrate_commands(tmp_path: Path) -> None:
    import json

    sarif_path = tmp_path / "out.sarif"
    pr_md_path = tmp_path / "pr.md"
    gate_res = runner.invoke(
        app,
        [
            "integrate",
            "gate",
            str(BENCHMARK_DIR),
            "--sarif-out",
            str(sarif_path),
            "--pr-comment-out",
            str(pr_md_path),
        ],
        env={"COLUMNS": "180"},
    )
    assert gate_res.exit_code == 2
    assert "GATE BLOCKED" in gate_res.stdout
    assert sarif_path.is_file()
    assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert pr_md_path.is_file()
    assert "<!-- ontrack-ai-report -->" in pr_md_path.read_text(encoding="utf-8")

    tpl_res = runner.invoke(app, ["integrate", "ci-template", "github"], env={"COLUMNS": "180"})
    assert tpl_res.exit_code == 0
    assert "ontrack integrate gate" in tpl_res.stdout

    aws_inv = tmp_path / "aws.json"
    aws_inv.write_text(json.dumps({"account_id": "111", "region": "us-east-1", "s3_buckets": []}), encoding="utf-8")
    cloud_out = tmp_path / "cloud_snap.json"
    cloud_res = runner.invoke(
        app,
        ["integrate", "cloud-inspect", "aws", "--input", str(aws_inv), "--out", str(cloud_out)],
        env={"COLUMNS": "180"},
    )
    assert cloud_res.exit_code == 0
    assert "CONNECTED" in cloud_res.stdout
    assert cloud_out.is_file()

    sched_res = runner.invoke(app, ["integrate", "schedule-eval", "0 6 * * 1", "--count", "3"], env={"COLUMNS": "180"})
    assert sched_res.exit_code == 0
    assert "06:00:00" in sched_res.stdout

    fleet_yaml = tmp_path / "fleet.yaml"
    fleet_yaml.write_text(
        f'organization: TestOrg\nprojects:\n  - project_id: p1\n    name: Shop\n    source_uri: "{BENCHMARK_DIR.as_posix()}"\n',
        encoding="utf-8",
    )
    fleet_res = runner.invoke(app, ["integrate", "fleet", str(fleet_yaml)], env={"COLUMNS": "180"})
    assert fleet_res.exit_code == 0
    assert "Fleet Readiness Overview" in fleet_res.stdout
    assert "BLOCKED" in fleet_res.stdout








