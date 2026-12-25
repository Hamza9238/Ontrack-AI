"""Rich terminal UI rendering for OnTrack AI reports."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ontrack.agents.models import MultiAgentRunReport, ReviewVerdict
from ontrack.architecture.models import (
    ArchitectureAuditResult,
    DesignConsistencyResult,
)
from ontrack.database.models import DatabaseAuditResult
from ontrack.devops.models import DevOpsAuditResult, HostingAuditResult
from ontrack.domain.discovery import ProjectStructureReport
from ontrack.domain.layers import AGENT_REGISTRY, LAYER_CATALOG, EngineeringLayer
from ontrack.domain.models import (
    ExecutionPlan,
    LayerStatus,
    ReadinessVerdict,
    Severity,
    UnifiedAssessmentReport,
)
from ontrack.domain.parameters import (
    LayerDetectionReport,
    get_parameter_specs,
)
from ontrack.integrations.models import FleetReadinessReport, ReleaseGateResult
from ontrack.observability.models import LogAuditResult, MonitoringAuditResult
from ontrack.performance.models import (
    CacheAuditResult,
    LoadTestReport,
    ScalingConfigAuditResult,
)
from ontrack.remediation.models import (
    ApprovalStatus,
    PatchVerificationStatus,
    RemediationSessionReport,
)
from ontrack.sandbox.models import (
    ExecutionStatus,
    SandboxExecutionResult,
    SandboxPreflightResult,
)
from ontrack.security.models import (
    AuthAuditResult,
    ConfigAuditResult,
    DastScanResult,
    DependencyAuditResult,
    SastScanResult,
    SecretScanResult,
)
from ontrack.testing.models import (
    ApiAuditSummary,
    FrontendAuditSummary,
    RegressionDiff,
    TestSuiteRun,
)

_STATUS_STYLE: dict[LayerStatus, str] = {
    LayerStatus.PASS: "bold green",
    LayerStatus.FAIL: "bold red",
    LayerStatus.PARTIAL: "bold yellow",
    LayerStatus.NOT_TESTED: "dim cyan",
    LayerStatus.NOT_APPLICABLE: "dim white",
    LayerStatus.INCONCLUSIVE: "bold magenta",
}

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_VERDICT_STYLE: dict[ReadinessVerdict, str] = {
    ReadinessVerdict.READY: "bold green",
    ReadinessVerdict.CONDITIONAL: "bold yellow",
    ReadinessVerdict.NEEDS_VERIFICATION: "bold cyan",
    ReadinessVerdict.BLOCKED: "bold red",
}


def render_layer_catalog(console: Console) -> None:
    """Display the 14 engineering layers, assigned agents, and required verification modes."""
    table = Table(
        title="OnTrack AI - 14 Engineering Layers",
        show_lines=True,
    )
    table.add_column("#", justify="right", style="bold")
    table.add_column("Engineering Layer", style="bold cyan")
    table.add_column("Assigned Agent", style="magenta")
    table.add_column("Verification Modes Required for Full PASS")
    table.add_column("Evaluates")

    for defn in LAYER_CATALOG:
        agent_name = AGENT_REGISTRY[defn.agent].display_name
        modes = ", ".join(m.value for m in defn.required_for_full_pass)
        table.add_row(
            str(defn.order),
            defn.display_name,
            agent_name,
            modes,
            defn.evaluates,
        )

    console.print(table)


def render_discovery_report(report: ProjectStructureReport, console: Console) -> None:
    """Render Phase 1 Project Discovery & Structure Report."""
    p = report.profile
    header = (
        f"[bold]Project:[/bold] {p.project_name}\n"
        f"[bold]Source:[/bold] {p.source_type.value} ({p.source_location})\n"
        f"[bold]Primary Language:[/bold] {p.primary_language or 'Unknown'}\n"
        f"[bold]Size:[/bold] {p.total_files} files | {p.total_directories} dirs | {p.total_lines:,} lines"
    )
    console.print(Panel(header, title="OnTrack AI - Project Discovery Report", border_style="cyan"))

    if p.languages:
        lang_table = Table(title="Languages")
        lang_table.add_column("Language", style="bold")
        lang_table.add_column("Files", justify="right")
        lang_table.add_column("Lines", justify="right")
        lang_table.add_column("Share", justify="right")
        for stat in p.languages[:12]:
            lang_table.add_row(
                stat.language,
                str(stat.file_count),
                f"{stat.line_count:,}",
                f"{stat.percentage:.1f}%",
            )
        console.print(lang_table)

    if p.frameworks:
        fw_table = Table(title="Detected Frameworks & Capabilities")
        fw_table.add_column("Category", style="magenta")
        fw_table.add_column("Framework / Tool", style="bold cyan")
        fw_table.add_column("Confidence")
        fw_table.add_column("Evidence Files")
        for fw in p.frameworks:
            fw_table.add_row(
                fw.category,
                fw.name,
                fw.confidence,
                ", ".join(fw.evidence_files[:3]),
            )
        console.print(fw_table)

    if p.infra_artifacts:
        infra_table = Table(title="Infrastructure & Configuration Artifacts")
        infra_table.add_column("Kind", style="yellow")
        infra_table.add_column("Path", style="bold")
        infra_table.add_column("Summary")
        for art in p.infra_artifacts:
            infra_table.add_row(art.kind, art.path, art.summary)
        console.print(infra_table)

    if p.dependencies:
        dep_table = Table(title=f"Dependencies ({len(p.dependencies)} total)")
        dep_table.add_column("Ecosystem", style="cyan")
        dep_table.add_column("Package", style="bold")
        dep_table.add_column("Version Spec")
        dep_table.add_column("Scope")
        dep_table.add_column("Manifest")
        for dep in p.dependencies[:25]:
            dep_table.add_row(
                dep.ecosystem,
                dep.name,
                dep.version_spec,
                "dev" if dep.is_dev else "runtime",
                dep.source_file,
            )
        console.print(dep_table)
        if len(p.dependencies) > 25:
            console.print(f"[dim]... and {len(p.dependencies) - 25} more dependencies.[/dim]")

    if report.warnings:
        console.print(
            Panel(
                "\n".join(f"- {w}" for w in report.warnings),
                title="Discovery Warnings",
                border_style="yellow",
            )
        )


def render_execution_plan(plan: ExecutionPlan, console: Console) -> None:
    """Render the Central Orchestrator's 14-layer execution plan."""
    table = Table(
        title=f"Central Orchestrator Execution Plan - {plan.project_name}",
        show_lines=True,
    )
    table.add_column("#", justify="right")
    table.add_column("Layer", style="bold cyan")
    table.add_column("Agent", style="magenta")
    table.add_column("Applicable")
    table.add_column("Planned Checks", overflow="fold")
    table.add_column("Unverified Modes (Future Phases)", overflow="fold")

    for lp in plan.layers:
        agent_name = AGENT_REGISTRY[lp.assigned_agent].display_name
        app_text = Text("YES", style="bold green") if lp.applicable else Text("NO", style="dim")
        checks_str = ", ".join(lp.planned_checks) if lp.planned_checks else "-"
        unverified_str = (
            ", ".join(m.value for m in lp.verification_modes_unverified)
            if lp.verification_modes_unverified
            else "-"
        )
        table.add_row(
            str(lp.order),
            lp.display_name,
            agent_name,
            app_text,
            checks_str,
            unverified_str,
        )

    console.print(table)
    for note in plan.notes:
        console.print(f"[dim]Note: {note}[/dim]")


def render_unified_report(report: UnifiedAssessmentReport, console: Console) -> None:
    """Render the full 14-Layer Unified Engineering Assessment Report."""
    rd = report.release_decision
    verdict_style = _VERDICT_STYLE[rd.verdict]
    summary_text = (
        f"[bold]Report ID:[/bold] {report.report_id}\n"
        f"[bold]Project:[/bold] {report.project.project_name} ({report.project.primary_language or 'Unknown'})\n"
        f"[bold]Release Decision:[/bold] [{verdict_style}]{rd.verdict.value}[/{verdict_style}]\n"
        f"[bold]Summary:[/bold] {rd.summary}\n"
        f"[bold]Evidence Records:[/bold] {len(report.evidence_store)} | "
        f"[bold]Findings:[/bold] {len(report.findings)}"
    )
    console.print(
        Panel(
            summary_text,
            title="OnTrack AI - Unified 14-Layer Engineering Assessment",
            border_style="red" if rd.verdict == ReadinessVerdict.BLOCKED else "cyan",
        )
    )

    layer_table = Table(title="14-Layer Assessment Matrix", show_lines=True)
    layer_table.add_column("#", justify="right")
    layer_table.add_column("Engineering Layer", style="bold")
    layer_table.add_column("Agent", style="magenta")
    layer_table.add_column("Status")
    layer_table.add_column("Findings", justify="right")
    layer_table.add_column("Evidence", justify="right")
    layer_table.add_column("Verification Details")

    for la in report.layer_assessments:
        status_text = Text(la.status.value, style=_STATUS_STYLE[la.status])
        agent_name = AGENT_REGISTRY[la.assigned_agent].display_name
        layer_table.add_row(
            str(la.order),
            la.display_name,
            agent_name,
            status_text,
            str(len(la.finding_ids)),
            str(len(la.evidence_ids)),
            la.status_reason,
        )

    console.print(layer_table)

    if report.findings:
        f_table = Table(title="Confirmed Findings (Evidence-Backed)", show_lines=True)
        f_table.add_column("ID", style="dim")
        f_table.add_column("Severity")
        f_table.add_column("Layer", style="cyan")
        f_table.add_column("Rule")
        f_table.add_column("Title & Location", style="bold")
        f_table.add_column("Evidence IDs")

        severity_rank = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        sorted_findings = sorted(
            report.findings, key=lambda f: (severity_rank[f.severity], f.layer.value, f.rule_id)
        )
        for f in sorted_findings:
            loc_strs = []
            for loc in f.affected_locations[:2]:
                if loc.file_path:
                    part = loc.file_path + (f":{loc.line_start}" if loc.line_start else "")
                    loc_strs.append(part)
                elif loc.endpoint:
                    loc_strs.append(loc.endpoint)
            title_cell = f.title + (f"\n[dim]{', '.join(loc_strs)}[/dim]" if loc_strs else "")
            f_table.add_row(
                f.finding_id,
                Text(f.severity.value.upper(), style=_SEVERITY_STYLE[f.severity]),
                f.layer.value,
                f.rule_id,
                title_cell,
                ", ".join(f.evidence_ids),
            )
        console.print(f_table)

    if rd.blocking_reasons:
        console.print(
            Panel(
                "\n".join(f"- {r}" for r in rd.blocking_reasons),
                title="Release Blockers",
                border_style="red",
            )
        )

    if rd.verification_gaps:
        console.print(
            Panel(
                "\n".join(f"- {g}" for g in rd.verification_gaps),
                title="Unverified Layers / Remaining Verification Gaps",
                border_style="yellow",
            )
        )


def render_sandbox_preflight(preflight: SandboxPreflightResult, console: Console) -> None:
    """Render Docker sandbox preflight diagnostics."""
    status_label = "[bold green]AVAILABLE[/bold green]" if preflight.available else "[bold red]UNAVAILABLE[/bold red]"
    lines = [
        f"[bold]Sandbox Status:[/bold] {status_label}",
        f"[bold]Docker Binary:[/bold] {preflight.docker_binary or 'not found'}",
        f"[bold]Client Version:[/bold] {preflight.client_version or 'unknown'}",
        f"[bold]Daemon Reachable:[/bold] {'yes' if preflight.daemon_reachable else 'no'}",
        f"[bold]Server Version:[/bold] {preflight.server_version or 'unknown'}",
    ]
    if preflight.error:
        lines.append(f"[bold red]Error:[/bold red] {preflight.error}")
    if preflight.recommended_actions:
        lines.append("[bold]Next Steps:[/bold]")
        for action in preflight.recommended_actions:
            lines.append(f"  - {action}")

    console.print(
        Panel(
            "\n".join(lines),
            title="OnTrack AI - Phase 2 Docker Sandbox Preflight",
            border_style="green" if preflight.available else "yellow",
        )
    )


def render_sandbox_result(result: SandboxExecutionResult, console: Console) -> None:
    """Render execution telemetry and collected artifacts from a sandbox run."""
    status_styles = {
        ExecutionStatus.SUCCEEDED: "bold green",
        ExecutionStatus.FAILED: "bold red",
        ExecutionStatus.TIMED_OUT: "bold yellow",
        ExecutionStatus.UNAVAILABLE: "bold yellow",
        ExecutionStatus.ERROR: "bold red",
    }
    st_style = status_styles[result.status]
    summary = (
        f"[bold]Run ID:[/bold] {result.run_id} | [bold]Step:[/bold] {result.step_id}\n"
        f"[bold]Status:[/bold] [{st_style}]{result.status.value.upper()}[/{st_style}] "
        f"(exit_code={result.exit_code}, timed_out={result.timed_out}, duration={result.duration_seconds:.2f}s)\n"
        f"[bold]Image:[/bold] {result.image}\n"
        f"[bold]Network Policy:[/bold] {result.network_policy.value}\n"
        f"[bold]Resource Limits:[/bold] memory={result.limits.memory_mb}m, "
        f"swap={result.limits.memory_swap_mb}m, cpus={result.limits.cpus}, pids={result.limits.pids_limit}\n"
        f"[bold]Artifact Directory:[/bold] {result.artifact_dir or 'none'}"
    )
    if result.error_message:
        summary += f"\n[bold red]Error:[/bold red] {result.error_message}"

    console.print(
        Panel(
            summary,
            title="OnTrack AI - Sandboxed Execution Telemetry",
            border_style="green" if result.status == ExecutionStatus.SUCCEEDED else "red",
        )
    )

    if result.artifacts:
        table = Table(title="Collected Artifacts (SHA-256 Verified)")
        table.add_column("Relative Path", style="bold cyan")
        table.add_column("Size (bytes)", justify="right")
        table.add_column("SHA-256 (prefix)")
        table.add_column("Truncated")
        for art in result.artifacts:
            table.add_row(
                art.relative_path,
                f"{art.size_bytes:,}",
                art.sha256[:16],
                "yes" if art.truncated else "no",
            )
        console.print(table)


def render_test_suite_run(suite: TestSuiteRun, console: Console) -> None:
    """Render Phase 3 unit/integration test execution, coverage, and flakiness report."""
    ok = suite.exit_code == 0 and suite.failed == 0 and suite.errors == 0
    status_badge = "[bold green]PASSED[/bold green]" if ok else "[bold red]FAILED[/bold red]"
    cov_line = (
        f"{suite.coverage.line_coverage_pct:.1f}% "
        f"({suite.coverage.covered_statements}/{suite.coverage.total_statements} stmts via {suite.coverage.tool})"
        if suite.coverage and suite.coverage.measured
        else "not measured"
    )
    cats = ", ".join(f"{k}: {v}" for k, v in suite.category_counts.items()) or "none"
    summary = (
        f"[bold]Project:[/bold] {suite.project_name}\n"
        f"[bold]Outcome:[/bold] {status_badge} (exit_code={suite.exit_code}, duration={suite.duration_seconds:.2f}s)\n"
        f"[bold]Counts:[/bold] total={suite.total_tests} | passed={suite.passed} | failed={suite.failed} | "
        f"errors={suite.errors} | skipped={suite.skipped}\n"
        f"[bold]Categories:[/bold] {cats}\n"
        f"[bold]Coverage:[/bold] {cov_line}"
    )
    if suite.flakiness is not None:
        summary += (
            f"\n[bold]Flakiness ({suite.flakiness.runs_executed} runs):[/bold] "
            f"{len(suite.flakiness.flaky_tests)} flaky test(s)"
        )
    console.print(
        Panel(
            summary,
            title="OnTrack AI - Phase 3 Functional Test Suite Report",
            border_style="green" if ok else "red",
        )
    )

    if suite.coverage and suite.coverage.files:
        cov_table = Table(title="Line Coverage Breakdown")
        cov_table.add_column("File", style="bold cyan")
        cov_table.add_column("Covered / Total", justify="right")
        cov_table.add_column("Coverage %", justify="right")
        for fstat in suite.coverage.files[:20]:
            cov_table.add_row(
                fstat.file_path,
                f"{fstat.covered} / {fstat.statements}",
                f"{fstat.line_rate:.1f}%",
            )
        console.print(cov_table)

    if suite.flakiness and suite.flakiness.flaky_tests:
        flaky_table = Table(title="Flaky Tests Detected", show_lines=True)
        flaky_table.add_column("Test Node ID", style="bold yellow")
        flaky_table.add_column("Passes", justify="right")
        flaky_table.add_column("Failures", justify="right")
        flaky_table.add_column("Outcome Sequence")
        for ft in suite.flakiness.flaky_tests:
            flaky_table.add_row(
                ft.node_id,
                str(ft.pass_count),
                str(ft.fail_count),
                " -> ".join(o.value for o in ft.outcomes),
            )
        console.print(flaky_table)


def render_regression_diff(diff: RegressionDiff, console: Console) -> None:
    """Render Phase 3 regression analysis comparing baseline vs current test run."""
    verdict = (
        "[bold red]REGRESSION DETECTED[/bold red]"
        if diff.has_regressions
        else "[bold green]NO REGRESSIONS[/bold green]"
    )
    delta_str = (
        f"{diff.coverage_delta_pct:+.2f}%"
        if diff.coverage_delta_pct is not None
        else "n/a"
    )
    body = (
        f"[bold]Verdict:[/bold] {verdict}\n"
        f"[bold]Summary:[/bold] {diff.summary}\n"
        f"[bold]Newly Failing:[/bold] {len(diff.newly_failing_tests)} | "
        f"[bold]Newly Passing:[/bold] {len(diff.newly_passing_tests)} | "
        f"[bold]Still Failing:[/bold] {len(diff.still_failing_tests)}\n"
        f"[bold]Added Tests:[/bold] {len(diff.added_tests)} | [bold]Removed Tests:[/bold] {len(diff.removed_tests)}\n"
        f"[bold]Coverage Delta:[/bold] {delta_str}"
    )
    console.print(
        Panel(
            body,
            title="OnTrack AI - Regression Analysis",
            border_style="red" if diff.has_regressions else "green",
        )
    )
    if diff.newly_failing_tests:
        console.print(
            Panel(
                "\n".join(f"- {t}" for t in diff.newly_failing_tests),
                title="Newly Failing Tests (Regressions)",
                border_style="red",
            )
        )


def render_api_audit(summary: ApiAuditSummary, console: Console) -> None:
    """Render Phase 3 API discovery and contract/boundary/authz test results."""
    status_text = (
        "[bold green]EXECUTED[/bold green]"
        if summary.runtime_executed
        else "[bold yellow]SKIPPED[/bold yellow]"
    )
    header = (
        f"[bold]Target:[/bold] {summary.target}\n"
        f"[bold]Status:[/bold] {status_text} (OpenAPI: {summary.openapi_source or 'none'})\n"
        f"[bold]Endpoints Discovered:[/bold] {len(summary.endpoints_discovered)} | "
        f"[bold]Tests Run:[/bold] {len(summary.results)} "
        f"(passed={summary.passed_count}, failed={summary.failed_count})\n"
        f"[bold]Auth Exposures:[/bold] {summary.unauthorized_exposure_count} | "
        f"[bold]5xx Errors:[/bold] {summary.server_error_count} | "
        f"[bold]Schema Violations:[/bold] {summary.schema_violation_count}"
    )
    if summary.skip_reason:
        header += f"\n[bold yellow]Skip Reason:[/bold yellow] {summary.skip_reason}"
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 3 API Testing Report (Layer 4)",
            border_style="red" if summary.failed_count else "cyan",
        )
    )
    if summary.results:
        tbl = Table(title="Generated API Test Cases", show_lines=True)
        tbl.add_column("ID", style="dim")
        tbl.add_column("Kind", style="magenta")
        tbl.add_column("Request", style="bold")
        tbl.add_column("Status", justify="right")
        tbl.add_column("Result")
        tbl.add_column("Details")
        for r in summary.results:
            res_txt = Text("PASS", style="bold green") if r.passed else Text("FAIL", style="bold red")
            tbl.add_row(
                r.case.case_id,
                r.case.kind,
                f"{r.case.method} {r.case.resolved_path}",
                str(r.actual_status_code or "-"),
                res_txt,
                r.failure_reason or f"OK ({r.duration_ms:.1f}ms)",
            )
        console.print(tbl)


def render_frontend_audit(summary: FrontendAuditSummary, console: Console) -> None:
    """Render Phase 3 Frontend static + Playwright E2E report."""
    header = (
        f"[bold]Static Files Scanned:[/bold] {summary.files_scanned}\n"
        f"[bold]Playwright Installed:[/bold] {'yes' if summary.playwright_available else 'no'}\n"
        f"[bold]Browser E2E Executed:[/bold] {'yes' if summary.runtime_executed else 'no'}"
        + (f" ({summary.target_url})" if summary.target_url else "")
        + f"\n[bold]Issues Found:[/bold] {len(summary.issues)}"
    )
    if summary.skip_reason:
        header += f"\n[bold yellow]Browser E2E Note:[/bold yellow] {summary.skip_reason}"
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 3 Frontend Audit (Layer 3)",
            border_style="red" if summary.issues else "cyan",
        )
    )
    if summary.issues:
        tbl = Table(title="Frontend UI, Validation & Accessibility Issues", show_lines=True)
        tbl.add_column("Rule", style="cyan")
        tbl.add_column("Severity")
        tbl.add_column("Category", style="magenta")
        tbl.add_column("Title", style="bold")
        tbl.add_column("Location")
        for iss in summary.issues:
            loc = f"{iss.file_or_url}:{iss.line}" if iss.line else iss.file_or_url
            tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, loc)
        console.print(tbl)


def render_security_scan(
    *,
    project_name: str,
    sast: SastScanResult,
    secrets: SecretScanResult,
    deps: DependencyAuditResult,
    config: ConfigAuditResult,
    console: Console,
) -> None:
    """Render Phase 4 SAST, Secret, Dependency CVE, and Container/IaC Config Audit report."""
    total_issues = len(sast.issues) + len(secrets.hits) + len(deps.vulnerabilities) + len(config.issues)
    used = sorted(set(sast.external_tools_used + secrets.external_tools_used + deps.external_tools_used + config.external_tools_used))
    unavail = sorted(set(sast.external_tools_unavailable + secrets.external_tools_unavailable + deps.external_tools_unavailable + config.external_tools_unavailable))
    header = (
        f"[bold]Project:[/bold] {project_name}\n"
        f"[bold]SAST:[/bold] {len(sast.issues)} issue(s) across {sast.files_scanned} file(s)\n"
        f"[bold]Secrets:[/bold] {len(secrets.hits)} hit(s) across {secrets.files_scanned} file(s)\n"
        f"[bold]Dependency CVEs:[/bold] {len(deps.vulnerabilities)} vuln(s) across {deps.dependencies_checked} dep(s)\n"
        f"[bold]Container / IaC Config:[/bold] {len(config.issues)} issue(s) across {config.files_audited} file(s)\n"
        f"[bold]External Scanners Active:[/bold] {', '.join(used) or 'built-in engines only'}\n"
        f"[bold]Optional Scanners Not Installed:[/bold] {', '.join(unavail) or 'none'}"
    )
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 4 Static Security, Secrets, CVE & Config Audit",
            border_style="red" if total_issues else "green",
        )
    )

    if total_issues > 0:
        tbl = Table(title=f"Security Findings ({total_issues})", show_lines=True)
        tbl.add_column("Rule / CVE", style="cyan")
        tbl.add_column("Severity")
        tbl.add_column("Category", style="magenta")
        tbl.add_column("Title", style="bold")
        tbl.add_column("Location")
        for iss in sast.issues + config.issues:
            loc = f"{iss.file_path}:{iss.line}" if iss.line else (iss.file_path or "-")
            tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, loc)
        for hit in secrets.hits:
            tbl.add_row(
                hit.rule_id,
                hit.severity.upper(),
                "secret",
                f"{hit.provider} ({hit.redacted_match})",
                f"{hit.file_path}:{hit.line}",
            )
        for v in deps.vulnerabilities:
            tbl.add_row(
                v.advisory_id,
                v.severity.upper(),
                "dependency",
                f"{v.package} {v.declared_version} (fix >= {v.fixed_version})",
                v.source_file,
            )
        console.print(tbl)


def render_dast_report(result: DastScanResult, console: Console) -> None:
    """Render Phase 4 Dynamic Application Security Testing (DAST) report."""
    status = "[bold green]EXECUTED[/bold green]" if result.runtime_executed else "[bold yellow]SKIPPED[/bold yellow]"
    body = (
        f"[bold]Target:[/bold] {result.target}\n"
        f"[bold]Status:[/bold] {status}\n"
        f"[bold]Probes:[/bold] {len(result.probes)} total | passed={result.passed_count} | failed={result.failed_count}"
    )
    if result.skip_reason:
        body += f"\n[bold yellow]Skip Reason:[/bold yellow] {result.skip_reason}"
    console.print(
        Panel(
            body,
            title="OnTrack AI - Phase 4 DAST Security Report (Layer 9)",
            border_style="red" if result.failed_count else "green",
        )
    )
    if result.probes:
        tbl = Table(title="DAST Security Probes", show_lines=True)
        tbl.add_column("Probe ID", style="cyan")
        tbl.add_column("Category", style="magenta")
        tbl.add_column("Severity")
        tbl.add_column("Result")
        tbl.add_column("Title & Details", style="bold")
        for p in result.probes:
            res_txt = Text("PASS", style="bold green") if p.passed else Text("FAIL", style="bold red")
            tbl.add_row(p.probe_id, p.category, p.severity.upper(), res_txt, f"{p.title}\n[dim]{p.detail}[/dim]")
        console.print(tbl)


def render_auth_audit(result: AuthAuditResult, console: Console) -> None:
    """Render Phase 4 Authentication, JWT, RBAC & IDOR Audit report."""
    status = "[bold green]EXECUTED[/bold green]" if result.runtime_executed else "[bold yellow]SKIPPED[/bold yellow]"
    body = (
        f"[bold]Target:[/bold] {result.target}\n"
        f"[bold]Status:[/bold] {status} (mode={result.mode})\n"
        f"[bold]Scenarios:[/bold] {len(result.scenarios)} total | passed={result.passed_count} | failed={result.failed_count}"
    )
    if result.skip_reason:
        body += f"\n[bold yellow]Skip Reason:[/bold yellow] {result.skip_reason}"
    console.print(
        Panel(
            body,
            title="OnTrack AI - Phase 4 Auth & Authorization Report (Layer 6)",
            border_style="red" if result.failed_count else "green",
        )
    )
    if result.scenarios:
        tbl = Table(title="Authentication, JWT, RBAC & IDOR Scenarios", show_lines=True)
        tbl.add_column("ID", style="dim")
        tbl.add_column("Rule", style="cyan")
        tbl.add_column("Category", style="magenta")
        tbl.add_column("Endpoint", style="bold")
        tbl.add_column("HTTP", justify="right")
        tbl.add_column("Result")
        tbl.add_column("Outcome")
        for s in result.scenarios:
            res_txt = Text("PASS", style="bold green") if s.passed else Text("FAIL", style="bold red")
            tbl.add_row(
                s.scenario_id,
                s.rule_id,
                s.category,
                f"{s.method} {s.endpoint}",
                str(s.actual_status_code or "-"),
                res_txt,
                s.title,
            )
        console.print(tbl)


def render_architecture_audit(result: ArchitectureAuditResult, console: Console) -> None:
    """Render Phase 5 System Architecture dependency graph & coupling metrics report."""
    header = (
        f"[bold]Project:[/bold] {result.project_name}\n"
        f"[bold]Detected Style:[/bold] {result.detected_style}\n"
        f"[bold]Dependency Graph:[/bold] {result.module_count} module(s) | {result.edge_count} internal edge(s) | "
        f"{len(result.cycles)} cycle(s)\n"
        f"[bold]Architecture Issues:[/bold] {len(result.issues)}"
    )
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 5 System Architecture Report (Layer 2)",
            border_style="red" if result.issues else "green",
        )
    )
    if result.modules:
        m_tbl = Table(title="Module Coupling & Complexity Metrics (Top 20)")
        m_tbl.add_column("Module", style="bold cyan")
        m_tbl.add_column("Role", style="magenta")
        m_tbl.add_column("Ca (In)", justify="right")
        m_tbl.add_column("Ce (Out)", justify="right")
        m_tbl.add_column("Instability", justify="right")
        m_tbl.add_column("Lines", justify="right")
        for m in sorted(result.modules, key=lambda x: (-x.efferent_coupling, -x.line_count))[:20]:
            m_tbl.add_row(
                m.module,
                m.role,
                str(m.afferent_coupling),
                str(m.efferent_coupling),
                f"{m.instability:.2f}",
                str(m.line_count),
            )
        console.print(m_tbl)

    if result.issues:
        i_tbl = Table(title="Architecture Findings", show_lines=True)
        i_tbl.add_column("Rule", style="cyan")
        i_tbl.add_column("Severity")
        i_tbl.add_column("Category", style="magenta")
        i_tbl.add_column("Title", style="bold")
        i_tbl.add_column("Location")
        for iss in result.issues:
            i_tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, iss.file_path or "-")
        console.print(i_tbl)


def render_design_consistency(result: DesignConsistencyResult, console: Console) -> None:
    """Render Phase 5 System Design Requirements Consistency Report."""
    header = (
        f"[bold]Project:[/bold] {result.project_name}\n"
        f"[bold]Docs Analyzed:[/bold] {len(result.docs_analyzed)}\n"
        f"[bold]Stated Requirements Checked:[/bold] {len(result.requirements_checked)}\n"
        f"[bold]Missing Workflows:[/bold] {len(result.missing_workflows)}"
    )
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 5 System Design Consistency Report (Layer 1)",
            border_style="red" if result.missing_workflows else "cyan",
        )
    )
    if result.requirements_checked:
        tbl = Table(title="Requirements Traceability", show_lines=True)
        tbl.add_column("ID", style="cyan")
        tbl.add_column("Capability", style="bold")
        tbl.add_column("Documented In")
        tbl.add_column("Status")
        tbl.add_column("Code Evidence")
        for r in result.requirements_checked:
            st = Text("IMPLEMENTED", style="bold green") if r.implemented else Text("MISSING", style="bold red")
            tbl.add_row(
                r.requirement_id,
                r.capability,
                ", ".join(r.documented_in),
                st,
                ", ".join(r.implementation_evidence[:3]) or "-",
            )
        console.print(tbl)


def render_database_audit(result: DatabaseAuditResult, console: Console) -> None:
    """Render Phase 5 Database Schema, EXPLAIN Query Benchmark & Backup/Storage Report."""
    header = (
        f"[bold]Project:[/bold] {result.project_name}\n"
        f"[bold]Tables Discovered:[/bold] {len(result.tables)} | "
        f"[bold]Migrations:[/bold] {len(result.migration_files)} | "
        f"[bold]Backup Artifacts:[/bold] {len(result.backup_artifacts)}\n"
        f"[bold]EXPLAIN Plans Tested:[/bold] {len(result.explain_results)}\n"
        f"[bold]Database Issues:[/bold] {len(result.issues)}"
    )
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 5 Database & Storage Report (Layer 5)",
            border_style="red" if result.issues else "green",
        )
    )
    if result.explain_results:
        q_tbl = Table(title="Query Performance & EXPLAIN QUERY PLAN", show_lines=True)
        q_tbl.add_column("Table.Column", style="bold cyan")
        q_tbl.add_column("Plan")
        q_tbl.add_column("Index?")
        q_tbl.add_column("Avg Latency", justify="right")
        for qr in result.explain_results:
            idx_txt = Text("INDEX", style="bold green") if qr.uses_index else Text("FULL SCAN", style="bold red")
            q_tbl.add_row(
                f"{qr.table_name}.{qr.column_name}",
                qr.plan_text,
                idx_txt,
                f"{qr.execution_ms:.3f} ms",
            )
        console.print(q_tbl)

    if result.issues:
        i_tbl = Table(title="Database & Storage Findings", show_lines=True)
        i_tbl.add_column("Rule", style="cyan")
        i_tbl.add_column("Severity")
        i_tbl.add_column("Category", style="magenta")
        i_tbl.add_column("Title", style="bold")
        i_tbl.add_column("Location")
        for iss in result.issues:
            loc = f"{iss.file_path}:{iss.line}" if iss.file_path and iss.line else (iss.file_path or iss.table_name or "-")
            i_tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, loc)
        console.print(i_tbl)


def render_cache_audit(result: CacheAuditResult, console: Console) -> None:
    """Render Phase 6 Caching & CDN static + runtime isolation report."""
    header = (
        f"[bold]Project:[/bold] {result.project_name}\n"
        f"[bold]Files Scanned:[/bold] {result.files_scanned}\n"
        f"[bold]Runtime Probes Executed:[/bold] {'yes' if result.runtime_executed else 'no'} ({len(result.probes)} probe(s))\n"
        f"[bold]Cache / CDN Issues:[/bold] {len(result.issues)}"
    )
    if result.skip_reason:
        header += f"\n[bold yellow]Runtime Note:[/bold yellow] {result.skip_reason}"
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 6 Caching & CDN Report (Layer 10)",
            border_style="red" if result.issues else "green",
        )
    )
    if result.probes:
        p_tbl = Table(title="Runtime HTTP Caching & Isolation Probes", show_lines=True)
        p_tbl.add_column("Probe ID", style="cyan")
        p_tbl.add_column("Endpoint", style="bold")
        p_tbl.add_column("Result")
        p_tbl.add_column("Details")
        for p in result.probes:
            st = Text("PASS", style="bold green") if p.passed else Text("FAIL", style="bold red")
            p_tbl.add_row(p.probe_id, p.endpoint, st, p.detail)
        console.print(p_tbl)

    if result.issues:
        i_tbl = Table(title="Caching & CDN Findings", show_lines=True)
        i_tbl.add_column("Rule", style="cyan")
        i_tbl.add_column("Severity")
        i_tbl.add_column("Category", style="magenta")
        i_tbl.add_column("Title", style="bold")
        i_tbl.add_column("Location")
        for iss in result.issues:
            loc = f"{iss.file_path}:{iss.line}" if iss.file_path and iss.line else (iss.file_path or iss.endpoint or "-")
            i_tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, loc)
        console.print(i_tbl)


def render_load_test_report(
    report: LoadTestReport,
    config_audit: ScalingConfigAuditResult | None,
    console: Console,
) -> None:
    """Render Phase 6 Load, Stress, Spike & Soak Benchmark + Scaling Bottlenecks."""
    rec_str = (
        "yes"
        if report.recovered_after_spike is True
        else ("NO" if report.recovered_after_spike is False else "n/a")
    )
    header = (
        f"[bold]Target:[/bold] {report.target}{report.endpoint}\n"
        f"[bold]Runtime Executed:[/bold] {'yes' if report.runtime_executed else 'no'}\n"
        f"[bold]Post-Spike Recovery:[/bold] {rec_str}\n"
        f"[bold]Runtime Bottlenecks:[/bold] {len(report.bottlenecks)}\n"
        f"[bold]Optional External Load Tools:[/bold] available={', '.join(report.external_tools_available) or 'none'} | "
        f"not installed={', '.join(report.external_tools_unavailable) or 'none'}"
    )
    if report.skip_reason:
        header += f"\n[bold yellow]Skip Reason:[/bold yellow] {report.skip_reason}"
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 6 Performance & Scaling Report (Layer 14)",
            border_style="red" if report.bottlenecks else "green",
        )
    )
    if report.stages:
        s_tbl = Table(title="Workload Stage Telemetry (Baseline / Load / Stress / Spike / Soak)", show_lines=True)
        s_tbl.add_column("Profile", style="bold cyan")
        s_tbl.add_column("Conc", justify="right")
        s_tbl.add_column("Reqs", justify="right")
        s_tbl.add_column("RPS", justify="right")
        s_tbl.add_column("p50 (ms)", justify="right")
        s_tbl.add_column("p95 (ms)", justify="right")
        s_tbl.add_column("p99 (ms)", justify="right")
        s_tbl.add_column("Err %", justify="right")
        s_tbl.add_column("Mem Delta (KB)", justify="right")
        for st in report.stages:
            s_tbl.add_row(
                st.profile.value.upper(),
                str(st.concurrency),
                str(st.total_requests),
                f"{st.requests_per_second:.1f}",
                f"{st.latency_p50_ms:.2f}",
                f"{st.latency_p95_ms:.2f}",
                f"{st.latency_p99_ms:.2f}",
                f"{st.error_rate_pct:.1f}%",
                f"{st.telemetry.memory_delta_kb:+.1f}",
            )
        console.print(s_tbl)

    all_bottlenecks = list(report.bottlenecks)
    if config_audit is not None:
        all_bottlenecks.extend(config_audit.bottlenecks)

    if all_bottlenecks:
        b_tbl = Table(title="Identified Scaling Bottlenecks", show_lines=True)
        b_tbl.add_column("Rule", style="cyan")
        b_tbl.add_column("Severity")
        b_tbl.add_column("Category", style="magenta")
        b_tbl.add_column("Title", style="bold")
        b_tbl.add_column("Location")
        for b in all_bottlenecks:
            loc = f"{b.file_path}:{b.line}" if b.file_path and b.line else (b.file_path or report.endpoint)
            b_tbl.add_row(b.rule_id, b.severity.upper(), b.category, b.title, loc)
        console.print(b_tbl)


def render_hosting_audit(result: HostingAuditResult, console: Console) -> None:
    """Render Phase 7 Hosting, IaC, Env-Vars, Rollback & Cloud Integration Report (Layer 7)."""
    rb = result.rollback
    cl = result.cloud
    header = (
        f"[bold]Project:[/bold] {result.project_name}\n"
        f"[bold]Infra/IaC Files Audited:[/bold] {result.files_audited}\n"
        f"[bold]Env Vars:[/bold] {len(result.env_audit.referenced_in_code)} referenced | "
        f"{len(result.env_audit.declared_in_configs)} declared | "
        f"{len(result.env_audit.undocumented_vars)} undocumented\n"
        f"[bold]Rollback Configured:[/bold] {'yes' if rb.has_rollback_procedure else 'no'} | "
        f"[bold]Restart Sim:[/bold] {'passed ' + str(rb.restart_cycles_passed) + ' cycle(s) (' + (rb.health_endpoint or '-') + ')' if rb.restart_simulation_executed else 'skipped'}\n"
        f"[bold]Read-Only Cloud Connected:[/bold] {'yes (' + (cl.provider or '') + ')' if cl.connected else 'no'}\n"
        f"[bold]Issues Found:[/bold] {len(result.issues)}"
    )
    if cl.skip_reason:
        header += f"\n[bold yellow]Cloud Note:[/bold yellow] {cl.skip_reason}"
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 7 Hosting & Cloud Audit (Layer 7)",
            border_style="red" if result.issues else "green",
        )
    )
    if result.issues:
        tbl = Table(title="Hosting, IaC, Rollback & Cloud Findings", show_lines=True)
        tbl.add_column("Rule", style="cyan")
        tbl.add_column("Severity")
        tbl.add_column("Category", style="magenta")
        tbl.add_column("Title", style="bold")
        tbl.add_column("Location")
        for iss in result.issues:
            loc = f"{iss.file_path}:{iss.line}" if iss.file_path and iss.line else (iss.file_path or "-")
            tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, loc)
        console.print(tbl)


def render_devops_audit(result: DevOpsAuditResult, console: Console) -> None:
    """Render Phase 7 CI/CD Pipelines, Build Reproducibility & Git Governance Report (Layer 8)."""
    gh = result.git_hygiene
    header = (
        f"[bold]Project:[/bold] {result.project_name}\n"
        f"[bold]Workflows Audited:[/bold] {len(result.workflows_audited)} | "
        f"[bold]Lockfiles:[/bold] {len(gh.lockfiles_found)}\n"
        f"[bold]Git Repo:[/bold] {'yes' if gh.is_git_repo else 'no'} "
        f"(commits={gh.commit_count}, .gitignore={'yes' if gh.has_gitignore else 'no'}, "
        f"CODEOWNERS={'yes' if gh.has_codeowners else 'no'}, history_secrets={len(gh.sensitive_files_in_history)})\n"
        f"[bold]Remote Branch Protection Verified:[/bold] {'yes' if result.external_governance_verified else 'no'}\n"
        f"[bold]Issues Found:[/bold] {len(result.issues)}"
    )
    if result.external_skip_reason:
        header += f"\n[bold yellow]Governance Note:[/bold yellow] {result.external_skip_reason}"
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 7 CI/CD & Version Control Audit (Layer 8)",
            border_style="red" if result.issues else "green",
        )
    )
    if result.issues:
        tbl = Table(title="CI/CD & Version Control Findings", show_lines=True)
        tbl.add_column("Rule", style="cyan")
        tbl.add_column("Severity")
        tbl.add_column("Category", style="magenta")
        tbl.add_column("Title", style="bold")
        tbl.add_column("Location")
        for iss in result.issues:
            loc = f"{iss.file_path}:{iss.line}" if iss.file_path and iss.line else (iss.file_path or "-")
            tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, loc)
        console.print(tbl)


def render_log_audit(result: LogAuditResult, console: Console) -> None:
    """Render Phase 8 Error Tracking & Logs Audit Report (Layer 11)."""
    rt = result.runtime
    header = (
        f"[bold]Project:[/bold] {result.project_name}\n"
        f"[bold]Files Scanned:[/bold] {result.files_scanned}\n"
        f"[bold]Capabilities:[/bold] structured_logging={'yes' if result.has_structured_logging else 'no'} | "
        f"correlation_ids={'yes' if result.has_request_correlation else 'no'} | "
        f"error_aggregation={'yes' if result.has_error_aggregation else 'no'}\n"
        f"[bold]Runtime Probe:[/bold] {'executed' if rt.executed else 'skipped'} "
        f"(request_id_echoed={'yes' if rt.request_id_echoed else 'no'}, "
        f"stack_leaked={'YES' if rt.client_stack_trace_leaked else 'no'}, "
        f"captured_logs={rt.captured_log_count})\n"
        f"[bold]Issues Found:[/bold] {len(result.issues)}"
    )
    if rt.skip_reason:
        header += f"\n[bold yellow]Runtime Note:[/bold yellow] {rt.skip_reason}"
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 8 Error Tracking & Logs Report (Layer 11)",
            border_style="red" if result.issues else "green",
        )
    )
    if result.issues:
        tbl = Table(title="Error Tracking & Logging Findings", show_lines=True)
        tbl.add_column("Rule", style="cyan")
        tbl.add_column("Severity")
        tbl.add_column("Category", style="magenta")
        tbl.add_column("Title", style="bold")
        tbl.add_column("Location")
        for iss in result.issues:
            loc = f"{iss.file_path}:{iss.line}" if iss.file_path and iss.line else (iss.file_path or iss.endpoint or "-")
            tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, loc)
        console.print(tbl)


def render_monitoring_audit(result: MonitoringAuditResult, console: Console) -> None:
    """Render Phase 8 Monitoring, Alert Simulation & Distributed Tracing Report (Layer 12)."""
    header = (
        f"[bold]Project:[/bold] {result.project_name}\n"
        f"[bold]Metrics Instrumentation:[/bold] {'yes' if result.has_metrics_instrumentation else 'no'} | "
        f"/metrics live={'yes (' + str(len(result.metrics_exposed)) + ' metrics)' if result.metrics_endpoint_live else 'no'}\n"
        f"[bold]Distributed Tracing:[/bold] {'yes' if result.has_distributed_tracing else 'no'}\n"
        f"[bold]Alert Rules:[/bold] {len(result.alert_rules)} parsed | {len(result.alert_simulations)} simulated\n"
        f"[bold]Golden Signals:[/bold] covered={', '.join(result.golden_signals_covered) or 'none'} | "
        f"missing={', '.join(result.golden_signals_missing) or 'none'}\n"
        f"[bold]External Alert Delivery Verified:[/bold] {'yes' if result.external_delivery_verified else 'no'}\n"
        f"[bold]Issues Found:[/bold] {len(result.issues)}"
    )
    if result.external_skip_reason:
        header += f"\n[bold yellow]Delivery Note:[/bold yellow] {result.external_skip_reason}"
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 8 Monitoring, Alerts & Tracing Report (Layer 12)",
            border_style="red" if result.issues else "green",
        )
    )
    if result.alert_simulations:
        s_tbl = Table(title="Simulated Alert Rule Verification", show_lines=True)
        s_tbl.add_column("Alert Name", style="bold cyan")
        s_tbl.add_column("Expression")
        s_tbl.add_column("Normal")
        s_tbl.add_column("Breach")
        s_tbl.add_column("Result")
        for s in result.alert_simulations:
            st = Text("PASS", style="bold green") if s.passed else Text("FAIL", style="bold red")
            s_tbl.add_row(
                s.alert_name,
                s.expr,
                "silent" if not s.fired_on_normal else "FIRED",
                "FIRED" if s.fired_on_failure else "silent",
                st,
            )
        console.print(s_tbl)

    if result.issues:
        i_tbl = Table(title="Monitoring, Alerts & Tracing Findings", show_lines=True)
        i_tbl.add_column("Rule", style="cyan")
        i_tbl.add_column("Severity")
        i_tbl.add_column("Category", style="magenta")
        i_tbl.add_column("Title", style="bold")
        i_tbl.add_column("Location")
        for iss in result.issues:
            i_tbl.add_row(iss.rule_id, iss.severity.upper(), iss.category, iss.title, iss.file_path or "-")
        console.print(i_tbl)


def render_agent_roster(console: Console) -> None:
    """Display all 13 specialized OnTrack AI agents and their responsibilities."""
    table = Table(title="OnTrack AI - 13 Specialized Agents", show_lines=True)
    table.add_column("#", justify="right")
    table.add_column("Agent", style="bold magenta")
    table.add_column("Role ID", style="cyan")
    table.add_column("Main Responsibility")
    table.add_column("Engineering Layers")
    for idx, defn in enumerate(AGENT_REGISTRY.values(), start=1):
        layers_str = ", ".join(l.value for l in defn.layers) if defn.layers else "Cross-cutting (all 14 layers)"
        table.add_row(str(idx), defn.display_name, defn.role.value, defn.responsibility, layers_str)
    console.print(table)


def render_multi_agent_report(report: MultiAgentRunReport, console: Console) -> None:
    """Render Phase 9 LangGraph Multi-Agent Workflow Report, Review, Hallucination Eval & Remediation Plan."""
    render_unified_report(report.assessment_report, console)

    ev = report.llm_eval
    verified_cnt = sum(1 for r in report.finding_reviews if r.verdict == ReviewVerdict.VERIFIED)
    eval_badge = "[bold green]GROUNDED (PASS)[/bold green]" if ev.passed else "[bold red]HALLUCINATION FLAGGED[/bold red]"
    summary = (
        f"[bold]Workflow ID:[/bold] {report.workflow_id} | [bold]Engine:[/bold] {report.engine}\n"
        f"[bold]LLM Backend:[/bold] {report.llm_backend}\n"
        f"[bold]Pipeline Nodes:[/bold] {' -> '.join(report.workflow_nodes_executed)}\n"
        f"[bold]Agents Executed:[/bold] {sum(1 for r in report.agent_records if r.executed)} / {len(report.agent_records)}\n"
        f"[bold]Review Agent:[/bold] {verified_cnt}/{len(report.finding_reviews)} findings verified against SHA-256 evidence\n"
        f"[bold]Hallucination Eval:[/bold] {eval_badge} (grounding={ev.grounding_rate_pct:.1f}%, flags={len(ev.flags)})\n"
        f"[bold]Remediation Proposals:[/bold] {len(report.remediation_proposals)} (all gated on human approval)"
    )
    console.print(
        Panel(
            summary,
            title="OnTrack AI - Phase 9 Multi-Agent Orchestration Summary",
            border_style="green" if ev.passed else "red",
        )
    )

    a_tbl = Table(title="Specialized Agent Execution & Grounded AI Interpretations", show_lines=True)
    a_tbl.add_column("Agent", style="bold magenta")
    a_tbl.add_column("Active")
    a_tbl.add_column("Evd", justify="right")
    a_tbl.add_column("Conf", justify="right")
    a_tbl.add_column("AI Interpretation (Separated from Evidence)")
    for rec in report.agent_records:
        act = Text("YES", style="bold green") if rec.executed else Text("SKIP", style="dim")
        conf = f"{rec.ai_interpretation.confidence:.2f}" if rec.ai_interpretation else "-"
        interp_txt = rec.ai_interpretation.summary if rec.ai_interpretation else "-"
        a_tbl.add_row(rec.display_name, act, str(len(rec.evidence_ids_cited)), conf, interp_txt)
    console.print(a_tbl)

    if report.remediation_proposals:
        r_tbl = Table(title="Prioritized Remediation Proposals (Top 15)", show_lines=True)
        r_tbl.add_column("ID", style="dim")
        r_tbl.add_column("Priority")
        r_tbl.add_column("Layer", style="cyan")
        r_tbl.add_column("Proposal", style="bold")
        r_tbl.add_column("Verification Command")
        for prop in report.remediation_proposals[:15]:
            p_style = "bold red" if prop.priority in {"P0", "P1"} else "yellow"
            r_tbl.add_row(
                prop.proposal_id,
                Text(prop.priority, style=p_style),
                prop.layer.value,
                prop.title,
                prop.verification_commands[0] if prop.verification_commands else "-",
            )
        console.print(r_tbl)


_PATCH_STATUS_STYLE: dict[PatchVerificationStatus, str] = {
    PatchVerificationStatus.PROPOSED: "cyan",
    PatchVerificationStatus.AWAITING_APPROVAL: "bold yellow",
    PatchVerificationStatus.REJECTED: "dim",
    PatchVerificationStatus.VERIFIED_FIXED: "bold green",
    PatchVerificationStatus.REGRESSION_ROLLED_BACK: "bold red",
    PatchVerificationStatus.FIX_INCOMPLETE: "bold magenta",
    PatchVerificationStatus.APPLY_FAILED: "bold red",
}


def render_remediation_report(
    report: RemediationSessionReport,
    console: Console,
    *,
    show_diffs: bool = False,
) -> None:
    """Render Phase 10 Remediation Engine session report, approval outcomes, and optional unified diffs."""
    mode_badge = (
        "[bold yellow]DRY-RUN PREVIEW (no files modified)[/bold yellow]"
        if report.dry_run
        else "[bold cyan]APPROVAL-GATED APPLY & VERIFY[/bold cyan]"
    )
    header = (
        f"[bold]Session ID:[/bold] {report.session_id} | [bold]Project:[/bold] {report.project_name}\n"
        f"[bold]Mode:[/bold] {mode_badge}\n"
        f"[bold]Findings:[/bold] {report.findings_before} -> {report.findings_after} "
        f"(net resolved: [bold green]{report.net_findings_resolved}[/bold green])\n"
        f"[bold]Patches:[/bold] proposed={report.patches_proposed} | "
        f"approved={report.patches_approved} | rejected={report.patches_rejected}\n"
        f"[bold]Verification:[/bold] verified_fixed={report.patches_verified_fixed} | "
        f"rolled_back={report.patches_rolled_back} | incomplete={report.patches_incomplete} | "
        f"success_rate=[bold]{report.patch_success_rate_pct:.1f}%[/bold]"
    )
    border = (
        "yellow"
        if report.dry_run
        else ("green" if report.patches_rolled_back == 0 and report.patches_incomplete == 0 else "red")
    )
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 10 Remediation Engine Report",
            border_style=border,
        )
    )

    if report.outcomes:
        tbl = Table(title="Patch Approval, QA Regression & Re-Verification Outcomes", show_lines=True)
        tbl.add_column("Patch ID", style="cyan", overflow="fold")
        tbl.add_column("Rule", style="bold", overflow="fold")
        tbl.add_column("Layer", overflow="fold")
        tbl.add_column("Approval")
        tbl.add_column("Verification Status", overflow="fold")
        tbl.add_column("QA Reg")
        tbl.add_column("Re-Ver")
        tbl.add_column("Details", overflow="fold")
        for out in report.outcomes:
            app_style = (
                "bold green"
                if out.approval.status == ApprovalStatus.APPROVED
                else ("yellow" if out.approval.status == ApprovalStatus.PENDING else "dim")
            )
            st_style = _PATCH_STATUS_STYLE.get(out.status, "white")
            qa_txt = (
                Text("REGRESSED", style="bold red")
                if out.regression_detected
                else (Text("PASS", style="green") if out.regression_tests_run else Text("-", style="dim"))
            )
            rv_txt = (
                Text("RESOLVED", style="bold green")
                if out.finding_resolved
                else (Text("FAILED", style="bold red") if out.security_reverified else Text("-", style="dim"))
            )
            tbl.add_row(
                out.patch_id,
                out.rule_id,
                out.layer.value,
                Text(out.approval.status.value.upper(), style=app_style),
                Text(out.status.value.upper(), style=st_style),
                qa_txt,
                rv_txt,
                out.detail,
            )
        console.print(tbl)

    if show_diffs and report.patches:
        for patch in report.patches:
            diff_chunks = [edit.unified_diff for edit in patch.edits if edit.unified_diff]
            diff_body = "\n".join(diff_chunks).strip() or "(empty diff)"
            console.print(
                Panel(
                    Text(diff_body),
                    title=f"{patch.patch_id} | {patch.rule_id} - {patch.summary}",
                    border_style="cyan",
                )
            )


def render_release_gate(result: ReleaseGateResult, console: Console) -> None:
    """Render Phase 12 CI/CD non-numeric release gate outcome."""
    badge = "[bold green]GATE PASSED (exit 0)[/bold green]" if result.passed else "[bold red]GATE BLOCKED (exit 2)[/bold red]"
    lines = [
        f"[bold]Decision:[/bold] {badge} | [bold]Verdict:[/bold] {result.verdict.value}",
        f"[bold]Findings:[/bold] total={result.findings_total} "
        f"(critical={result.critical_count}, high={result.high_count}, "
        f"medium={result.medium_count}, low={result.low_count})",
        f"[bold]Failed Layers:[/bold] {', '.join(result.failed_layers) or 'none'}",
    ]
    if result.reasons:
        lines.append("[bold red]Blocking Reasons:[/bold red]")
        for r in result.reasons:
            lines.append(f"  - {r}")
    console.print(
        Panel(
            "\n".join(lines),
            title="OnTrack AI - Phase 12 CI/CD Release Gate",
            border_style="green" if result.passed else "red",
        )
    )


def render_fleet_report(report: FleetReadinessReport, console: Console) -> None:
    """Render Phase 12 multi-project organization fleet readiness report and layer failure heatmap."""
    header = (
        f"[bold]Organization:[/bold] {report.organization} | [bold]Projects Audited:[/bold] {report.total_projects}\n"
        f"[bold]Verdicts:[/bold] READY={report.ready_count} | CONDITIONAL={report.conditional_count} | "
        f"NEEDS_VERIFICATION={report.needs_verification_count} | BLOCKED={report.blocked_count}\n"
        f"[bold]Org Findings:[/bold] total={report.total_findings} "
        f"(critical={report.total_critical}, high={report.total_high})"
    )
    console.print(
        Panel(
            header,
            title="OnTrack AI - Phase 12 Multi-Project Fleet Readiness Overview",
            border_style="red" if report.blocked_count > 0 else "green",
        )
    )
    if report.projects:
        tbl = Table(title="Fleet Project Matrix", show_lines=True)
        tbl.add_column("Project", style="bold cyan", overflow="fold")
        tbl.add_column("Team")
        tbl.add_column("Tier")
        tbl.add_column("Verdict")
        tbl.add_column("Findings", justify="right")
        tbl.add_column("Crit/High", justify="right")
        tbl.add_column("Failed Layers", overflow="fold")
        for p in report.projects:
            v_style = _VERDICT_STYLE.get(p.verdict, "white")
            tbl.add_row(
                p.name,
                p.team,
                p.tier,
                Text(p.verdict.value, style=v_style),
                str(p.findings_total),
                f"{p.critical_count}/{p.high_count}",
                ", ".join(p.failed_layers) or ("ERROR: " + p.error if p.error else "none"),
            )
        console.print(tbl)

    if report.layer_failure_heatmap:
        h_tbl = Table(title="Cross-Project Layer Failure Heatmap", show_lines=True)
        h_tbl.add_column("Engineering Layer", style="cyan")
        h_tbl.add_column("Projects Failing", justify="right", style="bold red")
        for layer_name, count in report.layer_failure_heatmap.items():
            h_tbl.add_row(layer_name, str(count))
        console.print(h_tbl)


def render_layer_detection(report: LayerDetectionReport, console: Console) -> None:
    """Render auto-detected layers and adjustable per-layer testing parameters."""
    header = (
        f"[bold]Project:[/bold] {report.project_name}\n"
        f"[bold]Auto-Detected Layers ({len(report.detected_layers)}/14):[/bold] "
        f"{', '.join(l.value for l in report.detected_layers) or 'none'}\n"
        f"[bold]Skipped / Not Present ({len(report.skipped_layers)}):[/bold] "
        f"{', '.join(l.value for l in report.skipped_layers) or 'none'}"
    )
    console.print(
        Panel(
            header,
            title="OnTrack AI - Auto-Detected Engineering Layers & Testing Parameters",
            border_style="cyan",
        )
    )
    tbl = Table(title="14 Engineering Layers & Active Testing Parameters", show_lines=True)
    tbl.add_column("#", justify="right")
    tbl.add_column("Layer", style="bold cyan", overflow="fold")
    tbl.add_column("Detected")
    tbl.add_column("Detection Evidence", overflow="fold")
    tbl.add_column("Adjustable Parameters (key=default)", overflow="fold")
    for item in report.layers:
        det_txt = Text("DETECTED", style="bold green") if item.detected else Text("NOT PRESENT", style="dim")
        params_str = ", ".join(
            f"{k}={v}" for k, v in item.effective_parameters.items()
        )
        tbl.add_row(
            str(item.order),
            f"{item.display_name}\n({item.layer.value})",
            det_txt,
            item.detection_reason,
            params_str,
        )
    console.print(tbl)


def render_parameter_catalog(
    layer: EngineeringLayer | None,
    console: Console,
) -> None:
    """Render all configurable testing parameters, defaults, bounds, and descriptions."""
    targets = [d for d in LAYER_CATALOG if layer is None or d.layer == layer]
    tbl = Table(title="OnTrack AI - Configurable Per-Layer Testing Parameters", show_lines=True)
    tbl.add_column("Layer", style="bold cyan", overflow="fold")
    tbl.add_column("Parameter Key", style="bold", overflow="fold")
    tbl.add_column("Type")
    tbl.add_column("Default")
    tbl.add_column("Bounds / Choices", overflow="fold")
    tbl.add_column("Description", overflow="fold")
    for defn in targets:
        for spec in get_parameter_specs(defn.layer):
            if spec.choices:
                bounds = ", ".join(spec.choices)
            elif spec.min_value is not None or spec.max_value is not None:
                bounds = f"[{spec.min_value}..{spec.max_value}] {spec.unit}".strip()
            else:
                bounds = spec.unit or "-"
            tbl.add_row(
                defn.layer.value,
                spec.key,
                spec.param_type.value,
                str(spec.default),
                bounds,
                spec.description,
            )
    console.print(tbl)

