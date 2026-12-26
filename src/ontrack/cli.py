"""OnTrack AI Typer CLI."""

from __future__ import annotations

import json
from pathlib import Path
import shlex
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
import typer

from ontrack import __version__
from ontrack.agents.llm import DeterministicEvidenceReasoner, OpenAICompatibleLLMClient
from ontrack.agents.workflow import MultiAgentWorkflow
from ontrack.architecture.analyzer import ArchitectureAnalyzer
from ontrack.architecture.design import DesignConsistencyAnalyzer
from ontrack.benchmark import evaluate_benchmark
from ontrack.database.analyzer import DatabaseAnalyzer
from ontrack.database.checks import get_phase5_checks
from ontrack.devops.checks import get_phase7_checks
from ontrack.devops.cicd import CicdGovernanceAuditor
from ontrack.devops.infra import InfraDeploymentAuditor
from ontrack.devops.models import CloudSnapshot, GitHubGovernanceSnapshot
from ontrack.discovery.ingest import open_project_source
from ontrack.discovery.scanner import discover_project
from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.parameters import AuditRunConfig, parse_param_overrides
from ontrack.observability.checks import get_phase8_checks
from ontrack.observability.logs import LogObservabilityAnalyzer
from ontrack.observability.models import AlertDeliverySnapshot
from ontrack.observability.monitoring import MonitoringAlertsAnalyzer
from ontrack.orchestrator.checks.static_baseline import get_default_checks
from ontrack.orchestrator.engine import run_audit
from ontrack.orchestrator.planner import ExecutionPlanner
from ontrack.performance.cache_cdn import CacheCdnAnalyzer
from ontrack.performance.checks import get_phase6_checks
from ontrack.performance.load_engine import LoadTestEngine, ScalingConfigAnalyzer
from ontrack.remediation.engine import RemediationEngine
from ontrack.remediation.models import (
    ApprovalStatus,
    GeneratedPatch,
    PatchApprovalRecord,
)
from ontrack.reporting.console import (
    render_agent_roster,
    render_api_audit,
    render_architecture_audit,
    render_auth_audit,
    render_cache_audit,
    render_dast_report,
    render_database_audit,
    render_design_consistency,
    render_devops_audit,
    render_discovery_report,
    render_execution_plan,
    render_fleet_report,
    render_frontend_audit,
    render_hosting_audit,
    render_layer_catalog,
    render_layer_detection,
    render_load_test_report,
    render_log_audit,
    render_monitoring_audit,
    render_multi_agent_report,
    render_parameter_catalog,
    render_regression_diff,
    render_release_gate,
    render_remediation_report,
    render_sandbox_preflight,
    render_sandbox_result,
    render_security_scan,
    render_test_suite_run,
    render_unified_report,
)
from ontrack.reporting.exporters import (
    export_report_agent_brief,
    export_report_json,
    export_report_markdown,
)
from ontrack.sandbox.artifacts import ArtifactStore
from ontrack.sandbox.checks import get_sandbox_checks
from ontrack.sandbox.docker_runner import DockerSandboxBackend
from ontrack.sandbox.models import NetworkPolicy, ResourceLimits, SandboxSpec
from ontrack.security.auth_engine import AuthSecurityEngine, AuthTestPolicy
from ontrack.security.checks import get_security_checks
from ontrack.security.dast import DastScanner
from ontrack.security.scanners import (
    ContainerConfigAuditor,
    DependencyAuditor,
    SastScanner,
    SecretScanner,
)
from ontrack.testing.api_engine import ApiTestingEngine
from ontrack.testing.checks import get_functional_checks
from ontrack.testing.frontend_engine import FrontendTestingEngine
from ontrack.testing.models import TestSuiteRun
from ontrack.testing.runner import FunctionalTestRunner, compare_regression

app = typer.Typer(
    name="ontrack",
    help="OnTrack AI - 14-Layer Software Engineering Audit, Testing, and Production Readiness Platform.",
    no_args_is_help=True,
)
sandbox_app = typer.Typer(
    name="sandbox",
    help="Phase 2 Secure Execution Engine: Docker sandbox preflight and isolated execution.",
    no_args_is_help=True,
)
test_app = typer.Typer(
    name="test",
    help="Phase 3 Functional Testing Engine: unit/integration/coverage, flakiness, regression, API, and Frontend E2E.",
    no_args_is_help=True,
)
security_app = typer.Typer(
    name="security",
    help="Phase 4 Security & Authentication Engine: SAST, secrets, dependency CVEs, IaC/container audits, DAST, and Auth/RBAC/IDOR.",
    no_args_is_help=True,
)
arch_app = typer.Typer(
    name="arch",
    help="Phase 5 System Design & Architecture Engine: dependency graphs, coupling, layering, Mermaid diagrams, and design consistency.",
    no_args_is_help=True,
)
db_app = typer.Typer(
    name="db",
    help="Phase 5 Database & Storage Engine: schema/FK/index inspection, N+1 detection, EXPLAIN query benchmarks, and backup/storage audits.",
    no_args_is_help=True,
)
perf_app = typer.Typer(
    name="perf",
    help="Phase 6 Performance & Scaling Engine: load/stress/spike/soak benchmarking, caching/CDN isolation, and bottleneck analysis.",
    no_args_is_help=True,
)
infra_app = typer.Typer(
    name="infra",
    help="Phase 7 Infrastructure & DevOps Engine: Docker/IaC/Env/Rollback/Cloud audits and CI/CD & Git governance.",
    no_args_is_help=True,
)
obs_app = typer.Typer(
    name="obs",
    help="Phase 8 Observability Engine: error/log analysis, Prometheus metrics & alert simulation, and distributed tracing.",
    no_args_is_help=True,
)
agents_app = typer.Typer(
    name="agents",
    help="Phase 9 AI Multi-Agent Orchestration: 13 specialized agents over LangGraph StateGraph with hallucination checks.",
    no_args_is_help=True,
)
remediate_app = typer.Typer(
    name="remediate",
    help="Phase 10 Remediation Engine: diff patches, human approval gates, QA regression rollback, and re-verification.",
    no_args_is_help=True,
)
web_app = typer.Typer(
    name="web",
    help="Phase 11 Web Dashboard & FastAPI Platform Backend: database init and HTTP server.",
    no_args_is_help=True,
)
integrate_app = typer.Typer(
    name="integrate",
    help="Phase 12 Production Integrations: CI/CD SARIF gate, cloud read-only inspection, schedules, notifications, and multi-project fleet.",
    no_args_is_help=True,
)
mcp_app = typer.Typer(
    name="mcp",
    help="Model Context Protocol (MCP) server for AI code editors (Antigravity, Cursor, Windsurf, Claude Code, VS Code).",
    no_args_is_help=True,
)
app.add_typer(sandbox_app, name="sandbox")
app.add_typer(test_app, name="test")
app.add_typer(security_app, name="security")
app.add_typer(arch_app, name="arch")
app.add_typer(db_app, name="db")
app.add_typer(perf_app, name="perf")
app.add_typer(infra_app, name="infra")
app.add_typer(obs_app, name="obs")
app.add_typer(agents_app, name="agents")
app.add_typer(remediate_app, name="remediate")
app.add_typer(web_app, name="web")
app.add_typer(integrate_app, name="integrate")
app.add_typer(mcp_app, name="mcp")
console = Console()


def _load_auth_policy(policy_path: Path | None) -> AuthTestPolicy | None:
    if policy_path is None:
        return None
    return AuthTestPolicy.model_validate(
        json.loads(policy_path.read_text(encoding="utf-8"))
    )


def _load_cloud_snapshot(path: Path | None) -> CloudSnapshot | None:
    if path is None:
        return None
    return CloudSnapshot.model_validate(json.loads(path.read_text(encoding="utf-8")))


def _load_github_snapshot(path: Path | None) -> GitHubGovernanceSnapshot | None:
    if path is None:
        return None
    return GitHubGovernanceSnapshot.model_validate(
        json.loads(path.read_text(encoding="utf-8"))
    )


def _load_alert_delivery_snapshot(path: Path | None) -> AlertDeliverySnapshot | None:
    if path is None:
        return None
    return AlertDeliverySnapshot.model_validate(
        json.loads(path.read_text(encoding="utf-8"))
    )


@app.command("version")
def version_cmd() -> None:
    """Show OnTrack AI CLI version."""
    console.print(f"OnTrack AI v{__version__}")


@app.command("layers")
def layers_cmd() -> None:
    """List all 14 engineering layers, assigned agents, and required verification modes."""
    render_layer_catalog(console)


@app.command("params")
def params_cmd(
    layer: Optional[str] = typer.Argument(
        None, help="Optional layer ID (e.g. 'security', 'testing', 'scaling') to filter parameters."
    ),
) -> None:
    """Display all adjustable per-layer testing parameters, defaults, bounds, and descriptions."""
    target_layer: EngineeringLayer | None = None
    if layer is not None:
        try:
            target_layer = EngineeringLayer(layer.strip().lower())
        except ValueError as exc:
            raise typer.BadParameter(f"Unknown engineering layer: {layer}") from exc
    render_parameter_catalog(target_layer, console)


@app.command("detect")
def detect_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    all_phases: bool = typer.Option(False, "--all-phases", help="Include Phase 3-8 checks in detection."),
    json_out: Optional[Path] = typer.Option(
        None, "--json", "-j", help="Optional path to save LayerDetectionReport JSON."
    ),
) -> None:
    """Auto-detect which of the 14 engineering layers exist in a project and display their testing parameters."""
    from ontrack.orchestrator.engine import AuditOrchestrator

    orch = AuditOrchestrator(
        enable_functional=all_phases,
        enable_security=all_phases,
        enable_arch_db=all_phases,
        enable_performance=all_phases,
        enable_devops=all_phases,
        enable_observability=all_phases,
    )
    report = orch.detect_workspace_layers(target)
    render_layer_detection(report, console)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved layer detection JSON to {json_out}[/green]")


@app.command("discover")
def discover_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    json_out: Optional[Path] = typer.Option(
        None, "--json", "-j", help="Optional path to save discovery report as JSON."
    ),
) -> None:
    """Run Phase 1 Project Discovery & Structure Analysis."""
    report = discover_project(target)
    render_discovery_report(report, console)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved discovery JSON to {json_out}[/green]")


@app.command("plan")
def plan_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    sandbox: bool = typer.Option(
        False, "--sandbox", help="Include Phase 2 Docker sandbox checks in the execution plan."
    ),
    functional: bool = typer.Option(
        False, "--functional", help="Include Phase 3 functional testing checks (API, Frontend, Coverage)."
    ),
    security: bool = typer.Option(
        False, "--security", help="Include Phase 4 security & auth checks (SAST, CVEs, IaC, DAST, AuthZ)."
    ),
    arch_db: bool = typer.Option(
        False, "--arch-db", help="Include Phase 5 architecture, design consistency, and database/EXPLAIN checks."
    ),
    performance: bool = typer.Option(
        False, "--performance", help="Include Phase 6 caching/CDN and load/stress/spike/soak scaling checks."
    ),
    devops: bool = typer.Option(
        False, "--devops", help="Include Phase 7 hosting/IaC/rollback/cloud and CI/CD governance checks."
    ),
    observability: bool = typer.Option(
        False, "--observability", help="Include Phase 8 logging, metrics, alert simulation, and tracing checks."
    ),
) -> None:
    """Generate the Central Orchestrator's tailored 14-layer execution plan for a project."""
    discovery = discover_project(target)
    checks = list(get_default_checks())
    if sandbox:
        checks.extend(get_sandbox_checks())
    if functional:
        checks.extend(get_functional_checks())
    if security:
        checks.extend(get_security_checks())
    if arch_db:
        checks.extend(get_phase5_checks())
    if performance:
        checks.extend(get_phase6_checks())
    if devops:
        checks.extend(get_phase7_checks())
    if observability:
        checks.extend(get_phase8_checks())
    planner = ExecutionPlanner(checks)
    execution_plan = planner.build_plan(discovery.profile)
    render_execution_plan(execution_plan, console)


@app.command("audit")
def audit_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    sandbox: bool = typer.Option(
        False,
        "--sandbox",
        help="Enable Phase 2 hardened Docker sandbox checks (Dockerfile build & isolated pytest).",
    ),
    functional: bool = typer.Option(
        False,
        "--functional",
        help="Enable Phase 3 functional testing (unit/integration/coverage, API contract tests, Frontend checks).",
    ),
    security: bool = typer.Option(
        False,
        "--security",
        help="Enable Phase 4 security & auth checks (deep SAST, secrets, CVEs, IaC config, DAST, Auth/RBAC/IDOR).",
    ),
    arch_db: bool = typer.Option(
        False,
        "--arch-db",
        help="Enable Phase 5 system design, architecture coupling/layering, and database EXPLAIN/backup checks.",
    ),
    performance: bool = typer.Option(
        False,
        "--performance",
        help="Enable Phase 6 caching/CDN isolation and load/stress/spike/soak scaling checks.",
    ),
    devops: bool = typer.Option(
        False,
        "--devops",
        help="Enable Phase 7 hosting/IaC/rollback/cloud and CI/CD governance checks.",
    ),
    observability: bool = typer.Option(
        False,
        "--observability",
        help="Enable Phase 8 logging/PII/correlation, metrics/alert simulation, and tracing checks.",
    ),
    api_url: Optional[str] = typer.Option(
        None, "--api-url", help="Optional live base URL for API/DAST/Auth testing (e.g. http://localhost:8000)."
    ),
    asgi_app: Optional[str] = typer.Option(
        None, "--asgi-app", help="Optional ASGI module:attr target for in-process FastAPI testing (e.g. app.main:app)."
    ),
    frontend_url: Optional[str] = typer.Option(
        None, "--frontend-url", help="Optional live frontend URL for Playwright E2E checks."
    ),
    error_endpoint: Optional[str] = typer.Option(
        None, "--error-endpoint", help="Optional endpoint path that triggers a controlled 5xx error for log diagnostics."
    ),
    auth_policy: Optional[Path] = typer.Option(
        None, "--auth-policy", help="Optional JSON file describing AuthTestPolicy for RBAC/IDOR/login verification."
    ),
    cloud_snapshot: Optional[Path] = typer.Option(
        None, "--cloud-snapshot", help="Optional JSON file containing a read-only CloudSnapshot for Layer 7."
    ),
    github_snapshot: Optional[Path] = typer.Option(
        None, "--github-snapshot", help="Optional JSON file containing a read-only GitHubGovernanceSnapshot for Layer 8."
    ),
    alert_delivery_snapshot: Optional[Path] = typer.Option(
        None, "--alert-delivery-snapshot", help="Optional JSON file containing an AlertDeliverySnapshot for Layer 12."
    ),
    flakiness_runs: int = typer.Option(
        1, "--flakiness-runs", min=1, max=10, help="Repeat test suite N times to detect flaky tests."
    ),
    min_coverage: float = typer.Option(
        60.0, "--min-coverage", min=0.0, max=100.0, help="Minimum acceptable line coverage percentage."
    ),
    mode: str = typer.Option(
        "auto",
        "--mode",
        help="Layer selection mode: 'auto' (auto-detect present layers) or 'manual' (only test --layer selections).",
    ),
    layer: Optional[list[str]] = typer.Option(
        None,
        "--layer",
        "-l",
        help="Manually select specific engineering layer(s) to test (implies --mode manual when provided).",
    ),
    param: Optional[list[str]] = typer.Option(
        None,
        "--param",
        "-p",
        help="Adjust a per-layer testing parameter as `<layer>.<key>=<value>` (repeatable, e.g. `hosting_cloud.require_healthcheck=false`).",
    ),
    artifacts_dir: Path = typer.Option(
        Path(".ontrack-artifacts"),
        "--artifacts-dir",
        help="Directory where sandbox logs and artifacts are collected.",
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json", "-j", help="Save Unified Assessment Report as JSON."
    ),
    markdown_out: Optional[Path] = typer.Option(
        None, "--markdown", "-m", help="Save Unified Assessment Report as Markdown."
    ),
    prompt_out: Optional[Path] = typer.Option(
        None,
        "--prompt-out",
        "--text",
        "-t",
        help="Save layer-by-layer plain-text diagnosis & AI agent fix prompt (.txt).",
    ),
) -> None:
    """Run a 14-layer evidence-backed engineering assessment on a target project."""
    sel_layers: list[EngineeringLayer] = []
    for raw_l in layer or []:
        try:
            sel_layers.append(EngineeringLayer(raw_l.strip().lower()))
        except ValueError as exc:
            raise typer.BadParameter(f"Unknown engineering layer '{raw_l}'.") from exc

    effective_mode = "manual" if (sel_layers or mode.strip().lower() == "manual") else "auto"
    try:
        param_overrides = parse_param_overrides(list(param or []))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    run_config = AuditRunConfig(
        selection_mode=effective_mode,  # type: ignore[arg-type]
        selected_layers=sel_layers,
        layer_parameters=param_overrides,
    )
    report = run_audit(
        target,
        enable_sandbox=sandbox,
        enable_functional=functional,
        enable_security=security,
        enable_arch_db=arch_db,
        enable_performance=performance,
        enable_devops=devops,
        enable_observability=observability,
        artifacts_dir=artifacts_dir,
        api_url=api_url,
        asgi_app=asgi_app,
        frontend_url=frontend_url,
        error_endpoint=error_endpoint,
        auth_policy=_load_auth_policy(auth_policy),
        cloud_snapshot=_load_cloud_snapshot(cloud_snapshot),
        github_snapshot=_load_github_snapshot(github_snapshot),
        alert_delivery_snapshot=_load_alert_delivery_snapshot(alert_delivery_snapshot),
        flakiness_runs=flakiness_runs,
        min_coverage_pct=min_coverage,
        run_config=run_config,
    )
    render_unified_report(report, console)

    if json_out is not None:
        export_report_json(report, json_out)
        console.print(f"[green]Saved JSON report to {json_out}[/green]")
    if markdown_out is not None:
        export_report_markdown(report, markdown_out)
        console.print(f"[green]Saved Markdown report to {markdown_out}[/green]")
    if prompt_out is not None:
        target_path = Path(target)
        export_report_agent_brief(
            report,
            prompt_out,
            project_root=target_path if target_path.is_dir() else None,
        )
        console.print(f"[green]Saved AI agent fix prompt (.txt) to {prompt_out}[/green]")


@app.command("prompt")
def prompt_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    out: Path = typer.Option(
        Path("ontrack-fix-prompt.txt"),
        "--out",
        "-o",
        help="Output path for the plain-text 14-layer diagnosis & AI agent fix prompt (.txt).",
    ),
    all_phases: bool = typer.Option(
        False, "--all-phases", help="Enable all Phase 3-8 verification engines."
    ),
    mode: str = typer.Option(
        "auto",
        "--mode",
        help="Layer selection mode: 'auto' (auto-detect present layers) or 'manual'.",
    ),
    layer: Optional[list[str]] = typer.Option(
        None,
        "--layer",
        "-l",
        help="Manually select specific engineering layer(s) to test (implies --mode manual).",
    ),
    param: Optional[list[str]] = typer.Option(
        None,
        "--param",
        "-p",
        help="Adjust a per-layer testing parameter as `<layer>.<key>=<value>` (repeatable).",
    ),
    print_output: bool = typer.Option(
        False,
        "--print",
        help="Also echo the generated plain-text fix prompt to stdout.",
    ),
) -> None:
    """Export a plain-text (.txt) 14-layer diagnosis & ready-to-paste AI agent fix prompt."""
    sel_layers: list[EngineeringLayer] = []
    for raw_l in layer or []:
        try:
            sel_layers.append(EngineeringLayer(raw_l.strip().lower()))
        except ValueError as exc:
            raise typer.BadParameter(f"Unknown engineering layer '{raw_l}'.") from exc

    effective_mode = "manual" if (sel_layers or mode.strip().lower() == "manual") else "auto"
    try:
        param_overrides = parse_param_overrides(list(param or []))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    run_config = AuditRunConfig(
        selection_mode=effective_mode,  # type: ignore[arg-type]
        selected_layers=sel_layers,
        layer_parameters=param_overrides,
    )
    report = run_audit(
        target,
        enable_functional=all_phases,
        enable_security=all_phases,
        enable_arch_db=all_phases,
        enable_performance=all_phases,
        enable_devops=all_phases,
        enable_observability=all_phases,
        run_config=run_config,
    )
    target_path = Path(target)
    saved = export_report_agent_brief(
        report,
        out,
        project_root=target_path if target_path.is_dir() else None,
    )
    console.print(
        Panel(
            f"[bold]Project:[/bold] {report.project.project_name}\n"
            f"[bold]Verdict:[/bold] {report.release_decision.verdict.value}\n"
            f"[bold]Findings:[/bold] {len(report.findings)}\n"
            f"[bold]Saved Prompt (.txt):[/bold] {saved}",
            title="OnTrack AI - 14-Layer Fix Prompt Exported",
            border_style="green",
        )
    )
    if print_output:
        typer.echo(saved.read_text(encoding="utf-8"))


@app.command("benchmark")
def benchmark_cmd(
    benchmark_dir: Path = typer.Argument(
        Path("benchmarks/vulnerable_shop"),
        help="Path to a benchmark sample app containing expected_findings.json.",
    ),
    repeats: int = typer.Option(2, "--repeats", "-r", min=1, help="Number of runs to test determinism."),
) -> None:
    """Evaluate OnTrack AI's detection precision, recall, and determinism on a benchmark fixture."""
    metrics = evaluate_benchmark(benchmark_dir, repeat_runs=repeats)

    table = Table(title=f"Benchmark Evaluation - {metrics.benchmark_name}", show_lines=True)
    table.add_column("Metric", style="bold cyan")
    table.add_column("Value")
    table.add_row("Expected Defects", str(metrics.expected_count))
    table.add_row("Detected Expected", f"{len(metrics.detected_expected_rules)} ({', '.join(metrics.detected_expected_rules)})")
    table.add_row("Missed Expected", f"{len(metrics.missed_expected_rules)} ({', '.join(metrics.missed_expected_rules) or 'none'})")
    table.add_row("Unexpected / Extra Rules", f"{len(metrics.unexpected_rules)} ({', '.join(metrics.unexpected_rules) or 'none'})")
    table.add_row("Severity Mismatches", ", ".join(metrics.severity_mismatches) or "none")
    table.add_row("Recall", f"{metrics.recall * 100:.1f}%")
    table.add_row("Precision", f"{metrics.precision * 100:.1f}%")
    table.add_row("Deterministic Across Runs", "YES" if metrics.is_deterministic else "NO")
    console.print(table)


@sandbox_app.command("check")
def sandbox_check_cmd() -> None:
    """Verify Docker CLI and daemon availability for hardened sandbox execution."""
    backend = DockerSandboxBackend()
    preflight = backend.check_availability()
    render_sandbox_preflight(preflight, console)


@sandbox_app.command("run")
def sandbox_run_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    cmd: str = typer.Option(
        ...,
        "--cmd",
        "-c",
        help="Command to execute inside the hardened container (e.g. 'python -m pytest -q').",
    ),
    image: str = typer.Option(
        "python:3.13-slim",
        "--image",
        "-i",
        help="Container image to use for isolated execution.",
    ),
    memory_mb: int = typer.Option(512, "--memory-mb", min=64, max=16384, help="Memory limit in MB."),
    cpus: float = typer.Option(1.0, "--cpus", min=0.1, max=16.0, help="CPU core limit."),
    pids_limit: int = typer.Option(128, "--pids-limit", min=16, max=4096, help="Max process count."),
    timeout: int = typer.Option(60, "--timeout", min=1, max=3600, help="Wall-clock timeout in seconds."),
    network: NetworkPolicy = typer.Option(
        NetworkPolicy.NONE,
        "--network",
        help="Network policy: none (air-gapped), isolated_internal, or controlled_bridge.",
    ),
    artifacts_dir: Path = typer.Option(
        Path(".ontrack-artifacts"),
        "--artifacts-dir",
        help="Directory where logs and /artifacts files will be stored.",
    ),
) -> None:
    """Execute a command against a project inside a hardened Docker container with artifact collection."""
    parsed_cmd = shlex.split(cmd)
    if not parsed_cmd:
        raise typer.BadParameter("Command cannot be empty.")

    backend = DockerSandboxBackend()
    store = ArtifactStore(artifacts_dir)
    with open_project_source(target) as workspace:
        spec = SandboxSpec(
            step_id="manual_sandbox_run",
            image=image,
            command=parsed_cmd,
            workspace_path=workspace.root_path,
            timeout_seconds=timeout,
            network_policy=network,
            limits=ResourceLimits(
                memory_mb=memory_mb,
                cpus=cpus,
                pids_limit=pids_limit,
            ),
        )
        result = backend.run(spec, artifact_store=store)
    render_sandbox_result(result, console)


@test_app.command("suite")
def test_suite_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    coverage: bool = typer.Option(True, "--coverage/--no-coverage", help="Measure line code coverage."),
    flakiness_runs: int = typer.Option(1, "--flakiness-runs", "-r", min=1, max=10, help="Runs for flaky test detection."),
    save_baseline: Optional[Path] = typer.Option(
        None, "--save-baseline", "-o", help="Save TestSuiteRun JSON snapshot as a regression baseline."
    ),
) -> None:
    """Execute unit/integration/e2e test suites with coverage measurement and flakiness detection."""
    runner = FunctionalTestRunner()
    with open_project_source(target) as workspace:
        suite = runner.run_suite(
            workspace.root_path,
            measure_coverage=coverage,
            flakiness_runs=flakiness_runs,
        )
    render_test_suite_run(suite, console)
    if save_baseline is not None:
        save_baseline.parent.mkdir(parents=True, exist_ok=True)
        save_baseline.write_text(suite.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved baseline test snapshot to {save_baseline}[/green]")


@test_app.command("regression")
def test_regression_cmd(
    baseline_json: Path = typer.Argument(..., help="Path to previously saved TestSuiteRun baseline JSON."),
    target: str = typer.Argument(..., help="Path to local project to test against the baseline."),
    coverage: bool = typer.Option(True, "--coverage/--no-coverage", help="Measure coverage delta."),
) -> None:
    """Run the project test suite and compute behavioral & coverage regressions against a baseline."""
    baseline = TestSuiteRun.model_validate(
        json.loads(baseline_json.read_text(encoding="utf-8"))
    )
    runner = FunctionalTestRunner()
    with open_project_source(target) as workspace:
        current = runner.run_suite(workspace.root_path, measure_coverage=coverage)
    diff = compare_regression(baseline, current)
    render_test_suite_run(current, console)
    render_regression_diff(diff, console)


@test_app.command("api")
def test_api_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    api_url: Optional[str] = typer.Option(
        None, "--api-url", help="Live API base URL (e.g. http://localhost:8000)."
    ),
    asgi_app: Optional[str] = typer.Option(
        None, "--asgi-app", help="ASGI module:attr target (e.g. app.main:app)."
    ),
) -> None:
    """Discover OpenAPI endpoints and run generated contract, boundary, and authz tests."""
    engine = ApiTestingEngine()
    if api_url:
        summary = engine.test_live_url(api_url)
    else:
        with open_project_source(target) as workspace:
            summary = engine.test_project_asgi(workspace.root_path, asgi_target=asgi_app)
    render_api_audit(summary, console)


@test_app.command("frontend")
def test_frontend_cmd(
    target: str = typer.Argument(..., help="Path to local frontend project directory."),
    url: Optional[str] = typer.Option(
        None, "--url", help="Optional live frontend URL for Playwright multi-viewport E2E checks."
    ),
) -> None:
    """Run static form validation & accessibility checks plus optional Playwright browser E2E checks."""
    engine = FrontendTestingEngine()
    with open_project_source(target) as workspace:
        summary = engine.audit_frontend(workspace.root_path, target_url=url)
    render_frontend_audit(summary, console)


@security_app.command("scan")
def security_scan_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
) -> None:
    """Run SAST, secret entropy detection, dependency CVE auditing, and container/IaC config audits."""
    with open_project_source(target) as workspace:
        sast = SastScanner().scan(workspace.root_path)
        secrets = SecretScanner().scan(workspace.root_path)
        deps = DependencyAuditor().audit(workspace.root_path)
        config = ContainerConfigAuditor().audit(workspace.root_path)
        render_security_scan(
            project_name=workspace.project_name,
            sast=sast,
            secrets=secrets,
            deps=deps,
            config=config,
            console=console,
        )


@security_app.command("dast")
def security_dast_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    api_url: Optional[str] = typer.Option(
        None, "--api-url", help="Live base URL to probe with authorized DAST checks."
    ),
    asgi_app: Optional[str] = typer.Option(
        None, "--asgi-app", help="ASGI module:attr target (e.g. app.main:app)."
    ),
) -> None:
    """Run authorized DAST probes (security headers, CORS, XSS, SQLi leakage, path traversal, cookies)."""
    scanner = DastScanner()
    if api_url:
        result = scanner.scan_live_url(api_url)
    else:
        with open_project_source(target) as workspace:
            result = scanner.scan_project_asgi(workspace.root_path, asgi_target=asgi_app)
    render_dast_report(result, console)


@security_app.command("auth")
def security_auth_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    api_url: Optional[str] = typer.Option(
        None, "--api-url", help="Live base URL for dynamic auth/RBAC/IDOR testing."
    ),
    asgi_app: Optional[str] = typer.Option(
        None, "--asgi-app", help="ASGI module:attr target (e.g. app.main:app)."
    ),
    policy: Optional[Path] = typer.Option(
        None, "--policy", "-p", help="Path to AuthTestPolicy JSON for login, RBAC, and IDOR scenarios."
    ),
) -> None:
    """Run dynamic Authentication, JWT forgery/expiry, RBAC, and Object-Level Authorization (IDOR) tests."""
    engine = AuthSecurityEngine()
    loaded_policy = _load_auth_policy(policy)
    if api_url:
        result = engine.test_live_url(api_url, policy=loaded_policy)
    else:
        with open_project_source(target) as workspace:
            result = engine.test_project_asgi(
                workspace.root_path, asgi_target=asgi_app, policy=loaded_policy
            )
    render_auth_audit(result, console)


@arch_app.command("analyze")
def arch_analyze_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    mermaid_out: Optional[Path] = typer.Option(
        None, "--mermaid-out", "-m", help="Optional path to save Mermaid dependency graph (.mmd)."
    ),
) -> None:
    """Analyze module dependency graph, Ca/Ce coupling, cycles, and layering violations (Layer 2)."""
    with open_project_source(target) as workspace:
        result = ArchitectureAnalyzer().analyze(workspace.root_path)
    render_architecture_audit(result, console)
    if mermaid_out is not None and result.mermaid_diagram:
        mermaid_out.parent.mkdir(parents=True, exist_ok=True)
        mermaid_out.write_text(result.mermaid_diagram + "\n", encoding="utf-8")
        console.print(f"[green]Saved Mermaid architecture diagram to {mermaid_out}[/green]")


@arch_app.command("design")
def arch_design_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    mermaid_out: Optional[Path] = typer.Option(
        None, "--mermaid-out", "-m", help="Optional path to save Mermaid data-flow diagram (.mmd)."
    ),
) -> None:
    """Verify documented system design requirements against implementation evidence (Layer 1)."""
    with open_project_source(target) as workspace:
        result = DesignConsistencyAnalyzer().analyze(workspace.root_path)
    render_design_consistency(result, console)
    if mermaid_out is not None and result.mermaid_dataflow:
        mermaid_out.parent.mkdir(parents=True, exist_ok=True)
        mermaid_out.write_text(result.mermaid_dataflow + "\n", encoding="utf-8")
        console.print(f"[green]Saved Mermaid data-flow diagram to {mermaid_out}[/green]")


@db_app.command("audit")
def db_audit_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    benchmark: bool = typer.Option(
        True, "--benchmark/--no-benchmark", help="Run isolated SQLite EXPLAIN QUERY PLAN benchmark."
    ),
) -> None:
    """Inspect ORM/SQL schemas, indexes, N+1 loops, migrations, EXPLAIN query plans, and backups (Layer 5)."""
    with open_project_source(target) as workspace:
        result = DatabaseAnalyzer().analyze(
            workspace.root_path, run_query_benchmark=benchmark
        )
    render_database_audit(result, console)


@perf_app.command("cache")
def perf_cache_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    api_url: Optional[str] = typer.Option(None, "--api-url", help="Live base URL for HTTP cache/CDN probing."),
    asgi_app: Optional[str] = typer.Option(None, "--asgi-app", help="ASGI module:attr target (e.g. app.main:app)."),
    public_endpoint: str = typer.Option("/health", "--endpoint", help="Public endpoint to probe for cache/compression."),
    private_endpoint: Optional[str] = typer.Option(None, "--private-endpoint", help="Authenticated endpoint to test cross-user isolation."),
    user_a_token: Optional[str] = typer.Option(None, "--user-a-token", help="Bearer token for User A."),
    user_b_token: Optional[str] = typer.Option(None, "--user-b-token", help="Bearer token for User B."),
) -> None:
    """Audit Redis/cache TTL, key user-isolation, invalidation, HTTP caching headers, and compression (Layer 10)."""
    with open_project_source(target) as workspace:
        result = CacheCdnAnalyzer().audit_project(
            workspace.root_path,
            api_url=api_url,
            asgi_app=asgi_app,
            public_endpoint=public_endpoint,
            private_endpoint=private_endpoint,
            user_a_token=user_a_token,
            user_b_token=user_b_token,
        )
    render_cache_audit(result, console)


@perf_app.command("load")
def perf_load_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    api_url: Optional[str] = typer.Option(None, "--api-url", help="Live base URL for load/stress/spike/soak tests."),
    asgi_app: Optional[str] = typer.Option(None, "--asgi-app", help="ASGI module:attr target (e.g. app.main:app)."),
    endpoint: Optional[str] = typer.Option(None, "--endpoint", help="Endpoint path to benchmark (default auto-detected)."),
    concurrency: int = typer.Option(4, "--concurrency", "-c", min=1, max=64, help="Base concurrency level."),
    requests: int = typer.Option(20, "--requests", "-n", min=5, max=2000, help="Base request count per stage."),
) -> None:
    """Run Baseline, Load, Stress, Spike (+ recovery), and Soak tests plus bottleneck analysis (Layer 14)."""
    engine = LoadTestEngine()
    with open_project_source(target) as workspace:
        config_audit = ScalingConfigAnalyzer().analyze(workspace.root_path)
        if api_url:
            report = engine.benchmark_live_url(
                api_url,
                endpoint=endpoint or "/health",
                base_concurrency=concurrency,
                base_requests=requests,
            )
        else:
            report = engine.benchmark_project_asgi(
                workspace.root_path,
                asgi_target=asgi_app,
                endpoint=endpoint,
                base_concurrency=concurrency,
                base_requests=requests,
            )
    render_load_test_report(report, config_audit, console)


@infra_app.command("hosting")
def infra_hosting_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    api_url: Optional[str] = typer.Option(None, "--api-url", help="Optional live base URL for health/restart check."),
    asgi_app: Optional[str] = typer.Option(None, "--asgi-app", help="Optional ASGI module:attr for restart simulation."),
    cloud_snapshot: Optional[Path] = typer.Option(
        None, "--cloud-snapshot", help="Optional read-only CloudSnapshot JSON for cloud posture verification."
    ),
) -> None:
    """Audit Docker, IaC, env vars, rollback/restart resilience, and read-only cloud configuration (Layer 7)."""
    with open_project_source(target) as workspace:
        result = InfraDeploymentAuditor().audit(
            workspace.root_path,
            api_url=api_url,
            asgi_app=asgi_app,
            cloud_snapshot=_load_cloud_snapshot(cloud_snapshot),
        )
    render_hosting_audit(result, console)


@infra_app.command("cicd")
def infra_cicd_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    github_snapshot: Optional[Path] = typer.Option(
        None, "--github-snapshot", help="Optional read-only GitHubGovernanceSnapshot JSON."
    ),
    github_repo: Optional[str] = typer.Option(
        None, "--github-repo", help="Optional GitHub repo 'owner/name' for live read-only branch-protection audit."
    ),
    github_token: Optional[str] = typer.Option(
        None, "--github-token", envvar="GITHUB_TOKEN", help="Optional read-only GitHub token."
    ),
) -> None:
    """Audit CI/CD workflows, lockfile reproducibility, Git history hygiene, and branch protection (Layer 8)."""
    with open_project_source(target) as workspace:
        result = CicdGovernanceAuditor().audit(
            workspace.root_path,
            github_snapshot=_load_github_snapshot(github_snapshot),
            github_repo=github_repo,
            github_token=github_token,
        )
    render_devops_audit(result, console)


@obs_app.command("logs")
def obs_logs_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    api_url: Optional[str] = typer.Option(None, "--api-url", help="Optional live base URL for runtime log/correlation probes."),
    asgi_app: Optional[str] = typer.Option(None, "--asgi-app", help="Optional ASGI module:attr for runtime log capture."),
    error_endpoint: Optional[str] = typer.Option(None, "--error-endpoint", help="Optional 5xx endpoint to verify error diagnostics."),
) -> None:
    """Audit structured logging, PII scrubbing, exception diagnostics, and request correlation (Layer 11)."""
    with open_project_source(target) as workspace:
        result = LogObservabilityAnalyzer().audit(
            workspace.root_path,
            api_url=api_url,
            asgi_app=asgi_app,
            error_endpoint=error_endpoint,
        )
    render_log_audit(result, console)


@obs_app.command("monitoring")
def obs_monitoring_cmd(
    target: str = typer.Argument(..., help="Path to local project directory."),
    api_url: Optional[str] = typer.Option(None, "--api-url", help="Optional live base URL to probe /metrics."),
    asgi_app: Optional[str] = typer.Option(None, "--asgi-app", help="Optional ASGI module:attr to probe /metrics."),
    delivery_snapshot: Optional[Path] = typer.Option(
        None, "--delivery-snapshot", help="Optional read-only AlertDeliverySnapshot JSON."
    ),
) -> None:
    """Audit Prometheus metrics, golden-signal alerts, alert simulation, receivers, and tracing (Layer 12)."""
    with open_project_source(target) as workspace:
        result = MonitoringAlertsAnalyzer().audit(
            workspace.root_path,
            api_url=api_url,
            asgi_app=asgi_app,
            delivery_snapshot=_load_alert_delivery_snapshot(delivery_snapshot),
        )
    render_monitoring_audit(result, console)


@agents_app.command("list")
def agents_list_cmd() -> None:
    """Display all 13 specialized OnTrack AI agents and their owned engineering layers."""
    render_agent_roster(console)


@agents_app.command("run")
def agents_run_cmd(
    target: str = typer.Argument(..., help="Path to local directory, .zip archive, or Git URL."),
    all_phases: bool = typer.Option(
        False,
        "--all-phases",
        help="Enable all Phase 3-8 verification engines inside the LangGraph multi-agent run.",
    ),
    functional: bool = typer.Option(False, "--functional", help="Enable Phase 3 functional checks."),
    security: bool = typer.Option(False, "--security", help="Enable Phase 4 security & auth checks."),
    arch_db: bool = typer.Option(False, "--arch-db", help="Enable Phase 5 architecture & database checks."),
    performance: bool = typer.Option(False, "--performance", help="Enable Phase 6 caching & scaling checks."),
    devops: bool = typer.Option(False, "--devops", help="Enable Phase 7 hosting & CI/CD checks."),
    observability: bool = typer.Option(False, "--observability", help="Enable Phase 8 observability checks."),
    llm_url: Optional[str] = typer.Option(
        None, "--llm-url", help="Optional OpenAI-compatible API base URL (defaults to deterministic evidence reasoner)."
    ),
    llm_model: str = typer.Option("gpt-4o-mini", "--llm-model", help="Model name when --llm-url is configured."),
    json_out: Optional[Path] = typer.Option(None, "--json", "-j", help="Save full MultiAgentRunReport JSON."),
    mermaid_out: Optional[Path] = typer.Option(
        None, "--mermaid-out", "-m", help="Save LangGraph workflow Mermaid diagram (.mmd)."
    ),
) -> None:
    """Execute the 13-agent LangGraph StateGraph workflow with Review & Hallucination verification."""
    llm_client = (
        OpenAICompatibleLLMClient(base_url=llm_url, model_name=llm_model)
        if llm_url
        else DeterministicEvidenceReasoner()
    )
    workflow = MultiAgentWorkflow(
        llm=llm_client,
        enable_functional=all_phases or functional,
        enable_security=all_phases or security,
        enable_arch_db=all_phases or arch_db,
        enable_performance=all_phases or performance,
        enable_devops=all_phases or devops,
        enable_observability=all_phases or observability,
    )
    report = workflow.run(target)
    render_multi_agent_report(report, console)

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved multi-agent JSON report to {json_out}[/green]")
    if mermaid_out is not None:
        mermaid_out.parent.mkdir(parents=True, exist_ok=True)
        mermaid_out.write_text(report.mermaid_workflow + "\n", encoding="utf-8")
        console.print(f"[green]Saved LangGraph Mermaid diagram to {mermaid_out}[/green]")


@remediate_app.command("plan")
def remediate_plan_cmd(
    target: Path = typer.Argument(..., help="Path to local project directory to preview patches for."),
    show_diffs: bool = typer.Option(False, "--show-diffs", help="Print unified diffs for every proposed patch."),
    all_phases: bool = typer.Option(False, "--all-phases", help="Enable all Phase 3-8 checks during remediation discovery."),
    functional: bool = typer.Option(False, "--functional", help="Enable Phase 3 functional checks."),
    security: bool = typer.Option(False, "--security", help="Enable Phase 4 security & auth checks."),
    arch_db: bool = typer.Option(False, "--arch-db", help="Enable Phase 5 architecture & database checks."),
    performance: bool = typer.Option(False, "--performance", help="Enable Phase 6 caching & scaling checks."),
    devops: bool = typer.Option(False, "--devops", help="Enable Phase 7 hosting & CI/CD checks."),
    observability: bool = typer.Option(False, "--observability", help="Enable Phase 8 observability checks."),
    json_out: Optional[Path] = typer.Option(None, "--json", "-j", help="Save RemediationSessionReport JSON."),
) -> None:
    """Dry-run remediation planner: propose unified-diff patches without modifying any files."""
    engine = RemediationEngine(
        enable_functional=all_phases or functional,
        enable_security=all_phases or security,
        enable_arch_db=all_phases or arch_db,
        enable_performance=all_phases or performance,
        enable_devops=all_phases or devops,
        enable_observability=all_phases or observability,
    )
    report = engine.plan_patches(target)
    render_remediation_report(report, console, show_diffs=show_diffs)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved remediation plan JSON to {json_out}[/green]")


@remediate_app.command("apply")
def remediate_apply_cmd(
    target: Path = typer.Argument(..., help="Path to writable local project directory."),
    approve_all: bool = typer.Option(
        False, "--approve-all", help="Explicitly approve all proposed patches without per-patch prompts."
    ),
    approve: Optional[list[str]] = typer.Option(
        None,
        "--approve",
        "-a",
        help="Approve specific rule IDs (e.g. SEC-004) or finding IDs (repeatable).",
    ),
    interactive: bool = typer.Option(
        False, "--interactive", "-i", help="Review each unified diff interactively and approve/reject."
    ),
    reviewer: str = typer.Option("human", "--reviewer", help="Reviewer name recorded on approval records."),
    no_regression_tests: bool = typer.Option(
        False, "--no-regression-tests", help="Skip pytest regression checks after each patch."
    ),
    show_diffs: bool = typer.Option(False, "--show-diffs", help="Print unified diffs in the final report."),
    all_phases: bool = typer.Option(False, "--all-phases", help="Enable all Phase 3-8 checks for audit and re-verification."),
    functional: bool = typer.Option(False, "--functional", help="Enable Phase 3 functional checks."),
    security: bool = typer.Option(False, "--security", help="Enable Phase 4 security & auth checks."),
    arch_db: bool = typer.Option(False, "--arch-db", help="Enable Phase 5 architecture & database checks."),
    performance: bool = typer.Option(False, "--performance", help="Enable Phase 6 caching & scaling checks."),
    devops: bool = typer.Option(False, "--devops", help="Enable Phase 7 hosting & CI/CD checks."),
    observability: bool = typer.Option(False, "--observability", help="Enable Phase 8 observability checks."),
    json_out: Optional[Path] = typer.Option(None, "--json", "-j", help="Save RemediationSessionReport JSON."),
) -> None:
    """Apply human-approved patches with QA regression rollback and Security/Layer re-verification."""
    approved_rules: set[str] = set()
    approved_finding_ids: set[str] = set()
    for token in approve or []:
        if token.upper().startswith("FND-"):
            approved_finding_ids.add(token)
        else:
            approved_rules.add(token)

    def _interactive_approver(patch: GeneratedPatch) -> PatchApprovalRecord:
        diff_body = "\n".join(e.unified_diff for e in patch.edits if e.unified_diff).strip()
        console.print(
            Panel(
                Text(diff_body or "(no diff)"),
                title=f"Review {patch.patch_id} | {patch.rule_id} ({patch.severity.value.upper()}) - {patch.summary}",
                border_style="yellow",
            )
        )
        ok = typer.confirm(f"Approve and apply {patch.patch_id} ({patch.rule_id})?", default=False)
        return PatchApprovalRecord(
            patch_id=patch.patch_id,
            finding_id=patch.finding_id,
            rule_id=patch.rule_id,
            status=ApprovalStatus.APPROVED if ok else ApprovalStatus.REJECTED,
            reviewer=reviewer,
            reason="Approved interactively by human reviewer." if ok else "Rejected interactively by human reviewer.",
        )

    engine = RemediationEngine(
        enable_functional=all_phases or functional,
        enable_security=all_phases or security,
        enable_arch_db=all_phases or arch_db,
        enable_performance=all_phases or performance,
        enable_devops=all_phases or devops,
        enable_observability=all_phases or observability,
    )
    report = engine.run_session(
        target,
        dry_run=False,
        approve_all=approve_all,
        approved_rules=approved_rules or None,
        approved_finding_ids=approved_finding_ids or None,
        approver=_interactive_approver if interactive else None,
        run_regression_tests=not no_regression_tests,
        reviewer=reviewer,
    )
    render_remediation_report(report, console, show_diffs=show_diffs)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved remediation report JSON to {json_out}[/green]")


@web_app.command("init-db")
def web_init_db_cmd(
    db_url: Optional[str] = typer.Option(
        None, "--db-url", help="Database URL (PostgreSQL or SQLite; defaults to .ontrack-data/ontrack.db)."
    ),
) -> None:
    """Initialize OnTrack AI relational database tables (users, projects, scans, evidence, AI interpretations)."""
    from ontrack.web.config import WebSettings
    from ontrack.web.database import Base, build_engine, init_db

    cfg = WebSettings(database_url=db_url) if db_url else WebSettings()
    engine = build_engine(cfg.database_url)
    try:
        init_db(engine)
        tables = sorted(Base.metadata.tables.keys())
    finally:
        engine.dispose()
    console.print(
        Panel(
            f"[bold]Database URL:[/bold] {cfg.database_url}\n"
            f"[bold]Tables Ready ({len(tables)}):[/bold] {', '.join(tables)}",
            title="OnTrack AI - Phase 11 Database Initialized",
            border_style="green",
        )
    )


@web_app.command("reset-db")
def web_reset_db_cmd(
    db_url: Optional[str] = typer.Option(
        None, "--db-url", help="Database URL (PostgreSQL or SQLite; defaults to .ontrack-data/ontrack.db)."
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y", help="Confirm wiping all accounts, projects, scans, tokens, and artifacts."
    ),
) -> None:
    """Remove all existing accounts, projects, scans, tokens, and artifacts for a clean start."""
    from ontrack.web.config import WebSettings
    from ontrack.web.database import Base, build_engine, reset_db

    cfg = WebSettings(database_url=db_url) if db_url else WebSettings()
    if not yes:
        confirmed = typer.confirm(
            f"This will permanently delete ALL data in {cfg.database_url} and {cfg.artifact_dir}. Continue?",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Aborted. No data was deleted.[/yellow]")
            raise typer.Exit(code=0)

    engine = build_engine(cfg.database_url)
    try:
        reset_db(engine, cfg.artifact_dir)
        tables = sorted(Base.metadata.tables.keys())
    finally:
        engine.dispose()
    console.print(
        Panel(
            f"[bold]Database URL:[/bold] {cfg.database_url}\n"
            f"[bold]Artifacts Cleared:[/bold] {cfg.artifact_dir}\n"
            f"[bold]Fresh Tables ({len(tables)}):[/bold] {', '.join(tables)}",
            title="OnTrack AI - Database Reset Complete",
            border_style="green",
        )
    )


@web_app.command("serve")
def web_serve_cmd(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host address."),
    port: int = typer.Option(8000, "--port", "-p", min=1, max=65535, help="Bind HTTP port."),
    db_url: Optional[str] = typer.Option(None, "--db-url", help="Optional PostgreSQL or SQLite database URL."),
    artifact_dir: Optional[Path] = typer.Option(None, "--artifact-dir", help="Directory for report artifacts."),
) -> None:
    """Launch the OnTrack AI FastAPI REST API and built-in interactive web dashboard."""
    import uvicorn

    from ontrack.web.app import create_app
    from ontrack.web.config import WebSettings

    kwargs: dict[str, object] = {}
    if db_url:
        kwargs["database_url"] = db_url
    if artifact_dir:
        kwargs["artifact_dir"] = artifact_dir
    cfg = WebSettings(**kwargs)  # type: ignore[arg-type]
    web_application = create_app(cfg)
    console.print(
        f"[bold cyan]Starting OnTrack AI Web Dashboard on http://{host}:{port}[/bold cyan] "
        f"(OpenAPI docs at http://{host}:{port}/docs)"
    )
    uvicorn.run(web_application, host=host, port=port)


@integrate_app.command("gate")
def integrate_gate_cmd(
    target: str = typer.Argument(..., help="Local directory, .zip archive, or Git URL to audit."),
    fail_on_high: bool = typer.Option(False, "--fail-on-high", help="Block CI release gate on HIGH findings as well as CRITICAL."),
    require_no_failed_layers: bool = typer.Option(False, "--require-no-failed-layers", help="Block if any layer status is FAIL."),
    all_phases: bool = typer.Option(False, "--all-phases", help="Enable all Phase 3-8 checks."),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif-out", help="Write SARIF 2.1.0 report for GitHub/GitLab Code Scanning."),
    pr_comment_out: Optional[Path] = typer.Option(None, "--pr-comment-out", help="Write GitHub PR Markdown review summary."),
    prompt_out: Optional[Path] = typer.Option(
        None,
        "--prompt-out",
        "--text",
        "-t",
        help="Save layer-by-layer plain-text diagnosis & AI agent fix prompt (.txt).",
    ),
) -> None:
    """Run a 14-layer CI/CD release gate, optionally exporting SARIF 2.1.0 and PR Markdown review."""
    from ontrack.integrations.cicd import evaluate_release_gate, export_sarif
    from ontrack.integrations.github import format_pr_comment
    from ontrack.integrations.models import ReleaseGatePolicy

    report = run_audit(
        target,
        enable_functional=all_phases,
        enable_security=all_phases,
        enable_arch_db=all_phases,
        enable_performance=all_phases,
        enable_devops=all_phases,
        enable_observability=all_phases,
    )
    policy = ReleaseGatePolicy(
        block_on_critical=True,
        block_on_high=fail_on_high,
        block_on_blocked_verdict=True,
        require_no_failed_layers=require_no_failed_layers,
    )
    gate_result = evaluate_release_gate(report, policy)
    render_release_gate(gate_result, console)

    if sarif_out is not None:
        export_sarif(report, sarif_out)
        console.print(f"[green]Saved SARIF 2.1.0 report to {sarif_out}[/green]")
    if pr_comment_out is not None:
        pr_comment_out.parent.mkdir(parents=True, exist_ok=True)
        pr_comment_out.write_text(format_pr_comment(report), encoding="utf-8")
        console.print(f"[green]Saved PR review comment Markdown to {pr_comment_out}[/green]")
    if prompt_out is not None:
        target_path = Path(target)
        export_report_agent_brief(
            report,
            prompt_out,
            project_root=target_path if target_path.is_dir() else None,
        )
        console.print(f"[green]Saved AI agent fix prompt (.txt) to {prompt_out}[/green]")

    if not gate_result.passed:
        raise typer.Exit(code=gate_result.exit_code)


@integrate_app.command("ci-template")
def integrate_ci_template_cmd(
    provider: str = typer.Argument("github", help="CI provider: github, gitlab, or generic."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Optional output file path."),
) -> None:
    """Generate a hardened CI/CD workflow template wired to `ontrack integrate gate`."""
    from ontrack.integrations.cicd import generate_cicd_template

    tpl = generate_cicd_template(provider)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(tpl, encoding="utf-8")
        console.print(f"[green]Wrote {provider} CI template to {out}[/green]")
    else:
        console.print(tpl)


@integrate_app.command("cloud-inspect")
def integrate_cloud_inspect_cmd(
    provider: str = typer.Argument(..., help="Cloud connector: aws, gcp, azure, or file."),
    input_file: Optional[Path] = typer.Option(None, "--input", "-i", help="Optional read-only exported cloud inventory JSON."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Optional path to save normalized CloudSnapshot JSON."),
) -> None:
    """Execute a strictly read-only cloud configuration inspection and normalize to CloudSnapshot."""
    from ontrack.integrations.cloud import CloudSnapshotFileConnector, get_cloud_connector

    connector = get_cloud_connector(provider)
    if isinstance(connector, CloudSnapshotFileConnector) and input_file is not None:
        result = connector.inspect_file(input_file)
    else:
        raw = json.loads(input_file.read_text(encoding="utf-8")) if input_file is not None else None
        result = connector.inspect(raw_inventory=raw)

    status_txt = "[bold green]CONNECTED (read-only)[/bold green]" if result.connected else "[bold yellow]NOT CONNECTED[/bold yellow]"
    body = f"[bold]Provider:[/bold] {result.provider} | [bold]Status:[/bold] {status_txt}\n"
    if result.snapshot:
        s = result.snapshot
        body += (
            f"[bold]Account/Region:[/bold] {s.account_id or '-'} / {s.region or '-'}\n"
            f"[bold]Wildcard IAM:[/bold] {len(s.iam_wildcard_policies)} | "
            f"[bold]Public Buckets:[/bold] {len(s.public_storage_buckets)} | "
            f"[bold]Unencrypted DBs:[/bold] {len(s.unencrypted_databases)}\n"
            f"[bold]Multi-AZ:[/bold] {s.multi_az_enabled} | [bold]Backups:[/bold] {s.automated_backups_enabled} | "
            f"[bold]Secrets Manager:[/bold] {s.secret_manager_used}"
        )
    elif result.skip_reason:
        body += f"[yellow]{result.skip_reason}[/yellow]"
    console.print(Panel(body, title="OnTrack AI - Phase 12 Read-Only Cloud Inspection", border_style="cyan"))

    if out is not None and result.snapshot is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(result.snapshot.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved CloudSnapshot JSON to {out}[/green]")


@integrate_app.command("fleet")
def integrate_fleet_cmd(
    manifest: Path = typer.Argument(..., help="Path to multi-project FleetManifest YAML or JSON file."),
    team: Optional[str] = typer.Option(None, "--team", help="Optional team filter."),
    tag: Optional[str] = typer.Option(None, "--tag", help="Optional tag filter."),
    json_out: Optional[Path] = typer.Option(None, "--json", "-j", help="Save FleetReadinessReport JSON."),
) -> None:
    """Audit multiple projects defined in a FleetManifest and display an org-wide readiness heatmap."""
    from ontrack.integrations.fleet import FleetManager, load_fleet_manifest

    fleet_manifest = load_fleet_manifest(manifest)
    report = FleetManager().run_fleet(
        fleet_manifest,
        base_dir=manifest.resolve().parent,
        team_filter=team,
        tag_filter=tag,
    )
    render_fleet_report(report, console)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved fleet report JSON to {json_out}[/green]")


@integrate_app.command("schedule-eval")
def integrate_schedule_eval_cmd(
    cron_expr: str = typer.Argument(..., help="5-field UTC cron expression (e.g. '0 6 * * 1' or '@daily')."),
    count: int = typer.Option(5, "--count", "-n", min=1, max=20, help="Number of upcoming UTC runs to show."),
) -> None:
    """Validate a cron schedule expression and display upcoming UTC scan execution times."""
    from datetime import datetime, timezone
    from ontrack.integrations.scheduler import CronExpression

    cron = CronExpression.parse(cron_expr)
    upcoming = cron.upcoming_runs(datetime.now(timezone.utc), count=count)
    tbl = Table(title=f"Upcoming UTC Runs for '{cron.raw}'", show_lines=True)
    tbl.add_column("#", justify="right")
    tbl.add_column("UTC Timestamp", style="cyan")
    for idx, dt in enumerate(upcoming, start=1):
        tbl.add_row(str(idx), dt.isoformat())
    console.print(tbl)


@app.command("lsp")
def lsp_cmd() -> None:
    """Start OnTrack AI's universal Language Server Protocol (LSP) server over stdio."""
    from ontrack.lsp.server import serve_lsp_stdio

    serve_lsp_stdio()


@mcp_app.command("serve")
def mcp_serve_cmd() -> None:
    """Start OnTrack AI's Model Context Protocol (MCP) server over stdio for AI code editors."""
    from ontrack.mcp.server import serve_mcp_stdio

    serve_mcp_stdio()


if __name__ == "__main__":
    app()
