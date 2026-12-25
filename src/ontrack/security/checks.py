"""Phase 4 LayerCheck plugins for Layer 6 (Auth & Permissions) and Layer 9 (Security)."""

from __future__ import annotations

from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import (
    AffectedLocation,
    EvidenceRecord,
    Finding,
    Severity,
)
from ontrack.orchestrator.checks.base import CheckContext, CheckResult
from ontrack.security.auth_engine import AuthSecurityEngine, AuthTestPolicy
from ontrack.security.dast import DastScanner
from ontrack.security.scanners import (
    ContainerConfigAuditor,
    DependencyAuditor,
    SastScanner,
    SecretScanner,
)

_SEV_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class SecurityDeepSastAndDepsCheck:
    """Layer 9 (Static Analysis): Deep AST SAST, Shannon-entropy secret scanning, and dependency CVE auditing."""

    check_id = "security.deep_sast_secrets_deps"
    name = "Deep SAST, Entropy Secrets & Dependency CVE Audit"
    layer = EngineeringLayer.SECURITY
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        run_sast = bool(ctx.get_param(self.layer, "run_sast", True))
        run_secrets = bool(ctx.get_param(self.layer, "run_secret_scan", True))
        run_deps = bool(ctx.get_param(self.layer, "run_dependency_audit", True))
        entropy_thr = float(ctx.get_param(self.layer, "entropy_threshold", 3.4))

        from ontrack.security.models import DependencyAuditResult, SastScanResult, SecretScanResult

        sast_res = SastScanner().scan(ctx.root_path) if run_sast else SastScanResult()
        sec_res = (
            SecretScanner().scan(ctx.root_path, entropy_threshold=entropy_thr)
            if run_secrets
            else SecretScanResult()
        )
        dep_res = (
            DependencyAuditor().audit(ctx.root_path, ctx.profile.dependencies)
            if run_deps
            else DependencyAuditResult()
        )

        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.security_suite",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"SAST={len(sast_res.issues)} issue(s) across {sast_res.files_scanned} file(s); "
                f"Secrets={len(sec_res.hits)} hit(s); "
                f"Dependencies={len(dep_res.vulnerabilities)} CVE(s) across {dep_res.dependencies_checked} dep(s)."
            ),
            raw_output=(
                f"External tools used: {sorted(set(sast_res.external_tools_used + sec_res.external_tools_used + dep_res.external_tools_used))}\n"
                f"External tools unavailable: {sorted(set(sast_res.external_tools_unavailable + sec_res.external_tools_unavailable + dep_res.external_tools_unavailable))}\n"
                f"SAST findings: {len(sast_res.issues)}\n"
                f"Secret hits: {len(sec_res.hits)}\n"
                f"Dependency CVEs: {len(dep_res.vulnerabilities)}"
            ),
            structured_data={
                "sast": sast_res.model_dump(),
                "secrets": sec_res.model_dump(),
                "dependencies": dep_res.model_dump(),
            },
        )

        findings: list[Finding] = []

        for iss in sast_res.issues:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id=iss.rule_id,
                    layer=self.layer,
                    title=iss.title,
                    severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                    description=iss.description + (f" ({iss.cwe})" if iss.cwe else ""),
                    evidence_ids=[ev_id],
                    affected_locations=[
                        AffectedLocation(file_path=iss.file_path, line_start=iss.line)
                    ],
                    reproduction_steps=[
                        f"Inspect {iss.file_path}:{iss.line or 1} (`{iss.evidence_snippet}`)."
                    ],
                    recommendation=iss.recommendation or "Remediate the SAST vulnerability and add a regression test.",
                )
            )

        for hit in sec_res.hits:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id=hit.rule_id,
                    layer=self.layer,
                    title=f"Exposed secret detected: {hit.provider}",
                    severity=_SEV_MAP.get(hit.severity.lower(), Severity.CRITICAL),
                    description=(
                        f"Detected {hit.provider} ({hit.redacted_match}, entropy={hit.entropy}) "
                        f"at {hit.file_path}:{hit.line}."
                    ),
                    evidence_ids=[ev_id],
                    affected_locations=[
                        AffectedLocation(file_path=hit.file_path, line_start=hit.line)
                    ],
                    reproduction_steps=[f"Inspect {hit.file_path} line {hit.line}."],
                    recommendation="Rotate the credential immediately, purge it from Git history, and inject via a secret manager.",
                )
            )

        for vuln in dep_res.vulnerabilities:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id=vuln.advisory_id,
                    layer=self.layer,
                    title=f"Vulnerable dependency {vuln.package} ({vuln.declared_version}) — {vuln.advisory_id}",
                    severity=_SEV_MAP.get(vuln.severity.lower(), Severity.HIGH),
                    description=(
                        f"{vuln.summary} Declared `{vuln.package} {vuln.declared_version}` in {vuln.source_file} "
                        f"(vulnerable range {vuln.vulnerable_spec}; fixed in >= {vuln.fixed_version})."
                    ),
                    evidence_ids=[ev_id],
                    affected_locations=[AffectedLocation(file_path=vuln.source_file)],
                    reproduction_steps=[f"Inspect {vuln.source_file} for `{vuln.package}`."],
                    recommendation=f"Upgrade `{vuln.package}` to `>={vuln.fixed_version}` and re-run regression tests.",
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class SecurityConfigAuditCheck:
    """Layer 9 (Config Inspection): Container, Kubernetes, Terraform, and committed .env audits."""

    check_id = "security.container_and_iac_config"
    name = "Container, Kubernetes, Terraform & .env Security Audit"
    layer = EngineeringLayer.SECURITY
    verification_mode = VerificationMode.CONFIG_INSPECTION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        res = ContainerConfigAuditor().audit(ctx.root_path)
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.config_auditor",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=f"Audited {res.files_audited} infrastructure/config file(s); found {len(res.issues)} misconfiguration(s).",
            raw_output="\n".join(
                f"[{i.rule_id}] {i.file_path}: {i.title}" for i in res.issues
            )
            or f"Audited {res.files_audited} file(s); no container/IaC misconfigurations found.",
            structured_data=res.model_dump(),
        )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.HIGH),
                description=iss.description + (f" ({iss.cwe})" if iss.cwe else ""),
                evidence_ids=[ev_id],
                affected_locations=[
                    AffectedLocation(file_path=iss.file_path, line_start=iss.line)
                ],
                reproduction_steps=[f"Inspect {iss.file_path}."],
                recommendation=iss.recommendation,
            )
            for iss in res.issues
        ]

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class SecurityDastCheck:
    """Layer 9 (Automated Runtime Test): DAST probes for security headers, CORS, XSS, SQLi, traversal, cookies."""

    check_id = "security.dast_runtime_probes"
    name = "Dynamic Application Security Testing (DAST) Probes"
    layer = EngineeringLayer.SECURITY
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(
        self,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
    ) -> None:
        self._api_url = api_url
        self._asgi_app = asgi_app

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_backend_api or bool(self._api_url or self._asgi_app)

    def run(self, ctx: CheckContext) -> CheckResult:
        scanner = DastScanner()
        res = (
            scanner.scan_live_url(self._api_url)
            if self._api_url
            else scanner.scan_project_asgi(ctx.root_path, asgi_target=self._asgi_app)
        )

        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.dast_scanner",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"DAST ran {len(res.probes)} probe(s) on {res.target}: {res.passed_count} passed, {res.failed_count} failed."
                if res.runtime_executed
                else f"DAST skipped: {res.skip_reason}"
            ),
            raw_output=res.skip_reason
            or "\n".join(
                f"[{'PASS' if p.passed else 'FAIL'}] {p.probe_id} ({p.category}) {p.method} {p.target_path}: {p.title}"
                for p in res.probes
            ),
            structured_data=res.model_dump(),
        )

        if not res.runtime_executed:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=res.skip_reason or "No runtime target available for DAST.",
                evidence=[evidence],
            )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=p.probe_id,
                layer=self.layer,
                title=p.title,
                severity=_SEV_MAP.get(p.severity.lower(), Severity.MEDIUM),
                description=p.detail,
                evidence_ids=[ev_id],
                affected_locations=[AffectedLocation(endpoint=f"{p.method} {p.target_path}")],
                reproduction_steps=[f"Send DAST probe ({p.category}) {p.method} {p.target_path} against {res.target}."],
                recommendation=p.recommendation or "Harden HTTP security middleware and input handling.",
            )
            for p in res.probes
            if not p.passed
        ]

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class AuthDynamicSecurityCheck:
    """Layer 6 (Automated Runtime Test): JWT forgery/expiry, login, RBAC, and IDOR/BOLA tests."""

    check_id = "auth.dynamic_authz_engine"
    name = "Dynamic Authentication, JWT, RBAC & IDOR Test Engine"
    layer = EngineeringLayer.AUTH_PERMISSIONS
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(
        self,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        policy: AuthTestPolicy | None = None,
    ) -> None:
        self._api_url = api_url
        self._asgi_app = asgi_app
        self._policy = policy

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_auth or profile.has_backend_api or bool(self._policy)

    def run(self, ctx: CheckContext) -> CheckResult:
        engine = AuthSecurityEngine()
        res = (
            engine.test_live_url(self._api_url, policy=self._policy)
            if self._api_url
            else engine.test_project_asgi(
                ctx.root_path, asgi_target=self._asgi_app, policy=self._policy
            )
        )

        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.auth_security_engine",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Auth engine ({res.mode}) ran {len(res.scenarios)} scenario(s) on {res.target}: "
                f"{res.passed_count} passed, {res.failed_count} failed."
                if res.runtime_executed
                else f"Dynamic auth testing skipped: {res.skip_reason}"
            ),
            raw_output=res.skip_reason
            or "\n".join(
                f"[{'PASS' if s.passed else 'FAIL'}] {s.scenario_id} ({s.rule_id}/{s.category}) "
                f"{s.method} {s.endpoint} -> HTTP {s.actual_status_code}: {s.title}"
                for s in res.scenarios
            ),
            structured_data=res.model_dump(),
        )

        if not res.runtime_executed:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=res.skip_reason or "No runtime target or protected endpoints found.",
                evidence=[evidence],
            )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=s.rule_id,
                layer=self.layer,
                title=s.title,
                severity=_SEV_MAP.get(s.severity.lower(), Severity.CRITICAL),
                description=s.detail,
                evidence_ids=[ev_id],
                affected_locations=[AffectedLocation(endpoint=f"{s.method} {s.endpoint}")],
                reproduction_steps=[f"Replay {s.category} scenario against {s.method} {s.endpoint}."],
                recommendation=s.recommendation,
            )
            for s in res.scenarios
            if not s.passed
        ]

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


def get_security_checks(
    *,
    api_url: str | None = None,
    asgi_app: str | None = None,
    auth_policy: AuthTestPolicy | None = None,
) -> list:
    """Return Phase 4 security and authentication checks for Layers 6 and 9."""
    return [
        SecurityDeepSastAndDepsCheck(),
        SecurityConfigAuditCheck(),
        SecurityDastCheck(api_url=api_url, asgi_app=asgi_app),
        AuthDynamicSecurityCheck(
            api_url=api_url,
            asgi_app=asgi_app,
            policy=auth_policy,
        ),
    ]
