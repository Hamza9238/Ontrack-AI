"""Deterministic Phase 1 static & configuration checks across the 14 engineering layers."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
from typing import Iterable

import networkx as nx
import yaml

from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import (
    AffectedLocation,
    EvidenceRecord,
    Finding,
    Severity,
)
from ontrack.orchestrator.checks.base import CheckContext, CheckResult


def _iter_project_files(root: Path, suffixes: tuple[str, ...] | None = None) -> Iterable[Path]:
    for current_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        curr = Path(current_root)
        for fname in sorted(files):
            fpath = curr / fname
            if suffixes is None or fpath.suffix.lower() in suffixes:
                yield fpath


def _is_test_rel(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    parts = lower.split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "spec", "specs"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith(("_test.py", ".test.ts", ".spec.ts", ".test.js"))


class SystemDesignDocsCheck:
    """Layer 1: Inspect design documentation and architectural specifications."""

    check_id = "design.docs_presence"
    name = "Design & Requirements Documentation Inspection"
    layer = EngineeringLayer.SYSTEM_DESIGN
    verification_mode = VerificationMode.ARCHITECTURAL_EVIDENCE

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        docs = ctx.profile.doc_files
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.design_inspector",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=f"Found {len(docs)} documentation file(s) in repository.",
            raw_output="\n".join(docs) if docs else "No documentation files detected.",
            structured_data={"doc_files": docs, "count": len(docs)},
        )
        findings: list[Finding] = []
        if not docs and ctx.get_param(self.layer, "require_readme", True):
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="DESIGN-001",
                    layer=self.layer,
                    title="Missing system design and requirements documentation",
                    severity=Severity.MEDIUM,
                    description=(
                        "No README, architecture document, or requirements specification was found. "
                        "Without documented requirements, system design correctness cannot be verified."
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=[
                        "Inspect repository root and docs/ directory for README.md or architecture specs."
                    ],
                    recommendation=(
                        "Add a README.md and docs/architecture.md describing functional requirements, "
                        "system boundaries, user journeys, and data flows."
                    ),
                )
            )
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=[evidence],
            findings=findings,
        )


class PythonDependencyGraphCheck:
    """Layer 2: Build Python import dependency graph via AST + NetworkX to detect circular imports."""

    check_id = "architecture.python_dependency_graph"
    name = "Python AST + NetworkX Import Graph & Cycle Detection"
    layer = EngineeringLayer.SYSTEM_ARCHITECTURE
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(stat.language == "Python" for stat in profile.languages)

    def _module_name_for_path(self, root: Path, path: Path) -> str:
        rel = path.relative_to(root).with_suffix("")
        parts = list(rel.parts)
        if parts and parts[0] == "src":
            parts = parts[1:]
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        return ".".join(parts)

    def run(self, ctx: CheckContext) -> CheckResult:
        py_files = [
            p
            for p in _iter_project_files(ctx.root_path, (".py",))
            if not _is_test_rel(p.relative_to(ctx.root_path).as_posix())
        ]
        mod_to_rel: dict[str, str] = {}
        for p in py_files:
            mod = self._module_name_for_path(ctx.root_path, p)
            if mod:
                mod_to_rel[mod] = p.relative_to(ctx.root_path).as_posix()

        graph = nx.DiGraph()
        for mod in mod_to_rel:
            graph.add_node(mod)

        for p in py_files:
            src_mod = self._module_name_for_path(ctx.root_path, p)
            if not src_mod:
                continue
            try:
                tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=str(p))
            except SyntaxError:
                continue

            pkg_parts = src_mod.split(".")
            is_pkg_init = p.name == "__init__.py"
            base_pkg = pkg_parts if is_pkg_init else pkg_parts[:-1]

            for node in ast.walk(tree):
                imported_targets: list[str] = []
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported_targets.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        up = node.level - 1
                        prefix = base_pkg[: len(base_pkg) - up] if up <= len(base_pkg) else []
                        if node.module:
                            imported_targets.append(".".join(prefix + node.module.split(".")))
                        else:
                            for alias in node.names:
                                imported_targets.append(".".join(prefix + [alias.name]))
                    elif node.module:
                        imported_targets.append(node.module)
                        for alias in node.names:
                            imported_targets.append(f"{node.module}.{alias.name}")

                for target in imported_targets:
                    if target in mod_to_rel and target != src_mod:
                        graph.add_edge(src_mod, target)
                    else:
                        # Match parent internal module if importing a symbol from it
                        parts = target.split(".")
                        for cut in range(len(parts) - 1, 0, -1):
                            candidate = ".".join(parts[:cut])
                            if candidate in mod_to_rel and candidate != src_mod:
                                graph.add_edge(src_mod, candidate)
                                break

        cycles = sorted(
            [sorted(cycle) for cycle in nx.simple_cycles(graph)],
            key=lambda c: (len(c), c),
        )
        ev_id = ctx.next_evidence_id()
        raw_lines = [
            f"Modules analyzed: {graph.number_of_nodes()}",
            f"Internal import edges: {graph.number_of_edges()}",
            f"Circular dependency cycles detected: {len(cycles)}",
        ]
        for cyc in cycles[:20]:
            raw_lines.append("  Cycle: " + " -> ".join(cyc + [cyc[0]]))

        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.ast_networkx",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Analyzed {graph.number_of_nodes()} Python modules and "
                f"{graph.number_of_edges()} internal edges; found {len(cycles)} circular import cycle(s)."
            ),
            raw_output="\n".join(raw_lines),
            structured_data={
                "module_count": graph.number_of_nodes(),
                "edge_count": graph.number_of_edges(),
                "cycles": cycles,
            },
        )

        findings: list[Finding] = []
        for idx, cycle in enumerate(cycles[:10], start=1):
            locations = [
                AffectedLocation(file_path=mod_to_rel[m])
                for m in cycle
                if m in mod_to_rel
            ]
            cycle_str = " -> ".join(cycle + [cycle[0]])
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="ARCH-001",
                    layer=self.layer,
                    title=f"Circular module dependency detected ({cycle_str})",
                    severity=Severity.HIGH,
                    description=(
                        f"Modules participate in a circular import cycle ({cycle_str}). "
                        "Circular dependencies increase coupling, risk runtime ImportError failures, "
                        "and hinder independent testing and refactoring."
                    ),
                    evidence_ids=[ev_id],
                    affected_locations=locations,
                    reproduction_steps=[
                        f"Inspect imports across modules in cycle #{idx}: {cycle_str}.",
                        "Run `ontrack audit` to reproduce the NetworkX cycle graph.",
                    ],
                    recommendation=(
                        "Break the cycle by extracting shared interfaces/models into a lower-level "
                        "domain module or inverting one dependency via dependency injection."
                    ),
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=[evidence],
            findings=findings,
        )


class BackendStaticCheck:
    """Layer 4: Static inspection of backend API routes and CORS configuration."""

    check_id = "backend.static_api_inspection"
    name = "Static Backend Route & CORS Configuration Check"
    layer = EngineeringLayer.APIS_BACKEND
    verification_mode = VerificationMode.STATIC_ANALYSIS

    _ROUTE_RE = re.compile(
        r"""@(?:app|router)\.(get|post|put|patch|delete|options|head)\(\s*["']([^"']+)["']""",
        re.IGNORECASE,
    )

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_backend_api

    def run(self, ctx: CheckContext) -> CheckResult:
        routes: list[dict[str, object]] = []
        findings: list[Finding] = []
        cors_hits: list[AffectedLocation] = []

        for path in _iter_project_files(ctx.root_path, (".py",)):
            rel = path.relative_to(ctx.root_path).as_posix()
            if _is_test_rel(rel):
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            for lineno, line in enumerate(content.splitlines(), start=1):
                match = self._ROUTE_RE.search(line)
                if match:
                    routes.append(
                        {
                            "method": match.group(1).upper(),
                            "path": match.group(2),
                            "file": rel,
                            "line": lineno,
                        }
                    )

            if "CORSMiddleware" in content and 'allow_origins=["*"]' in content.replace(" ", "").replace("'", '"') and "allow_credentials=True" in content.replace(" ", ""):
                cors_hits.append(AffectedLocation(file_path=rel))

        ev_id = ctx.next_evidence_id()
        route_lines = [f"{r['method']} {r['path']} ({r['file']}:{r['line']})" for r in routes]
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.backend_static",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=f"Discovered {len(routes)} API route decorator(s) via static inspection.",
            raw_output="\n".join(route_lines) if route_lines else "No Python route decorators matched.",
            structured_data={"routes": routes, "cors_wildcard_with_credentials": [loc.file_path for loc in cors_hits]},
        )

        if cors_hits:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="API-001",
                    layer=self.layer,
                    title="Permissive wildcard CORS combined with allow_credentials=True",
                    severity=Severity.HIGH,
                    description=(
                        "CORSMiddleware is configured with wildcard origin '*' together with "
                        "allow_credentials=True, which exposes authenticated API endpoints to cross-origin abuse."
                    ),
                    evidence_ids=[ev_id],
                    affected_locations=cors_hits,
                    reproduction_steps=[
                        f"Inspect CORSMiddleware configuration in {cors_hits[0].file_path}."
                    ],
                    recommendation="Restrict allow_origins to an explicit allowlist of trusted frontend origins.",
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=[evidence],
            findings=findings,
        )


class DatabaseStaticCheck:
    """Layer 5: Static inspection of database schemas, migrations, and connection safety."""

    check_id = "database.static_schema_and_migrations"
    name = "Database Models & Migrations Presence Check"
    layer = EngineeringLayer.DATABASES_STORAGE
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_database

    def run(self, ctx: CheckContext) -> CheckResult:
        migration_artifacts = [
            a.path for a in ctx.profile.infra_artifacts if a.kind == "database_migration"
        ]
        model_files: list[str] = []
        raw_sql_concat: list[AffectedLocation] = []

        for path in _iter_project_files(ctx.root_path, (".py",)):
            rel = path.relative_to(ctx.root_path).as_posix()
            if _is_test_rel(rel):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "__tablename__" in text or "models.Model" in text:
                model_files.append(rel)

        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.database_static",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Detected {len(model_files)} ORM model file(s) and "
                f"{len(migration_artifacts)} migration artifact(s)."
            ),
            raw_output=(
                f"Model files: {model_files}\nMigration artifacts: {migration_artifacts}"
            ),
            structured_data={
                "model_files": model_files,
                "migration_artifacts": migration_artifacts,
            },
        )

        findings: list[Finding] = []
        if model_files and not migration_artifacts:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="DB-001",
                    layer=self.layer,
                    title="Database models defined without versioned migration tooling",
                    severity=Severity.MEDIUM,
                    description=(
                        "ORM database models were found, but no Alembic or migration directory was detected. "
                        "Schema changes without versioned migrations risk production drift and unsafe rollbacks."
                    ),
                    evidence_ids=[ev_id],
                    affected_locations=[AffectedLocation(file_path=f) for f in model_files],
                    reproduction_steps=[
                        "Check repository for alembic.ini or migrations/ directory alongside ORM models."
                    ],
                    recommendation=(
                        "Adopt versioned migrations (e.g., Alembic for SQLAlchemy) and test upgrade/downgrade paths."
                    ),
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=[evidence],
            findings=findings,
        )


class AuthStaticCheck:
    """Layer 6: Static inspection for authentication and authorization anti-patterns."""

    check_id = "auth.static_policy_check"
    name = "Static Authentication & Authorization Hygiene Check"
    layer = EngineeringLayer.AUTH_PERMISSIONS
    verification_mode = VerificationMode.STATIC_ANALYSIS

    _WEAK_HASH_RE = re.compile(r"hashlib\.(md5|sha1)\s*\(", re.IGNORECASE)
    _JWT_NOVERIFY_RE = re.compile(r"""["']verify_signature["']\s*:\s*False""", re.IGNORECASE)
    _ADMIN_ROUTE_RE = re.compile(
        r"""@(?:app|router)\.(get|post|put|patch|delete)\(\s*["']([^"']*admin[^"']*)["']""",
        re.IGNORECASE,
    )

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_auth or profile.has_backend_api

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        evidence_records: list[EvidenceRecord] = []

        for path in _iter_project_files(ctx.root_path, (".py",)):
            rel = path.relative_to(ctx.root_path).as_posix()
            if _is_test_rel(rel):
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = content.splitlines()

            for lineno, line in enumerate(lines, start=1):
                if self._WEAK_HASH_RE.search(line) and "password" in content.lower():
                    ev_id = ctx.next_evidence_id()
                    evidence_records.append(
                        EvidenceRecord.create(
                            evidence_id=ev_id,
                            layer=self.layer,
                            tool_name="ontrack.auth_static",
                            check_id=self.check_id,
                            verification_mode=self.verification_mode,
                            summary=f"Weak cryptographic hash used in {rel}:{lineno}",
                            raw_output=f"{rel}:{lineno}: {line.strip()}",
                            locations=[AffectedLocation(file_path=rel, line_start=lineno)],
                        )
                    )
                    findings.append(
                        Finding(
                            finding_id=ctx.next_finding_id(),
                            rule_id="AUTH-001",
                            layer=self.layer,
                            title="Weak hashing algorithm (MD5/SHA1) used in password context",
                            severity=Severity.CRITICAL,
                            description=(
                                f"Line {lineno} of {rel} uses MD5 or SHA1 in a module handling passwords. "
                                "Fast unsalted hashes are trivially cracked if the database is leaked."
                            ),
                            evidence_ids=[ev_id],
                            affected_locations=[AffectedLocation(file_path=rel, line_start=lineno)],
                            reproduction_steps=[f"Inspect {rel} at line {lineno}."],
                            recommendation="Use Argon2id or bcrypt (e.g., argon2-cffi or passlib[bcrypt]) for password hashing.",
                        )
                    )

                if self._JWT_NOVERIFY_RE.search(line):
                    ev_id = ctx.next_evidence_id()
                    evidence_records.append(
                        EvidenceRecord.create(
                            evidence_id=ev_id,
                            layer=self.layer,
                            tool_name="ontrack.auth_static",
                            check_id=self.check_id,
                            verification_mode=self.verification_mode,
                            summary=f"JWT signature verification disabled in {rel}:{lineno}",
                            raw_output=f"{rel}:{lineno}: {line.strip()}",
                            locations=[AffectedLocation(file_path=rel, line_start=lineno)],
                        )
                    )
                    findings.append(
                        Finding(
                            finding_id=ctx.next_finding_id(),
                            rule_id="AUTH-002",
                            layer=self.layer,
                            title="JWT signature verification disabled",
                            severity=Severity.CRITICAL,
                            description=(
                                f"JWT decoding disables signature verification at {rel}:{lineno}, "
                                "allowing attackers to forge arbitrary identity claims."
                            ),
                            evidence_ids=[ev_id],
                            affected_locations=[AffectedLocation(file_path=rel, line_start=lineno)],
                            reproduction_steps=[f"Inspect JWT decode options at {rel}:{lineno}."],
                            recommendation="Always verify JWT signatures, expiration (`exp`), audience, and issuer.",
                        )
                    )

                admin_match = self._ADMIN_ROUTE_RE.search(line)
                if admin_match:
                    route_path = admin_match.group(2)
                    snippet = "\n".join(lines[lineno - 1 : min(lineno + 8, len(lines))])
                    has_auth_guard = any(
                        tok in snippet
                        for tok in ("Depends(", "Security(", "login_required", "require_admin", "require_role", "current_user")
                    )
                    if not has_auth_guard:
                        ev_id = ctx.next_evidence_id()
                        evidence_records.append(
                            EvidenceRecord.create(
                                evidence_id=ev_id,
                                layer=self.layer,
                                tool_name="ontrack.auth_static",
                                check_id=self.check_id,
                                verification_mode=self.verification_mode,
                                summary=f"Admin route '{route_path}' lacks visible auth dependency in {rel}:{lineno}",
                                raw_output=snippet,
                                locations=[
                                    AffectedLocation(
                                        file_path=rel,
                                        line_start=lineno,
                                        endpoint=route_path,
                                    )
                                ],
                            )
                        )
                        findings.append(
                            Finding(
                                finding_id=ctx.next_finding_id(),
                                rule_id="AUTH-003",
                                layer=self.layer,
                                title=f"Admin endpoint '{route_path}' has no visible authorization guard",
                                severity=Severity.CRITICAL,
                                description=(
                                    f"The route '{route_path}' defined at {rel}:{lineno} does not declare "
                                    "an authentication or role-checking dependency in its handler signature."
                                ),
                                evidence_ids=[ev_id],
                                affected_locations=[
                                    AffectedLocation(
                                        file_path=rel,
                                        line_start=lineno,
                                        endpoint=route_path,
                                    )
                                ],
                                reproduction_steps=[
                                    f"Inspect handler for '{route_path}' at {rel}:{lineno}.",
                                    f"Send an unauthenticated or non-admin HTTP request to {route_path}.",
                                ],
                                recommendation=(
                                    "Enforce authentication and admin RBAC via framework dependencies "
                                    "(e.g., Depends(require_admin)) and verify with automated authorization tests."
                                ),
                            )
                        )

        if not evidence_records:
            evidence_records.append(
                EvidenceRecord.create(
                    evidence_id=ctx.next_evidence_id(),
                    layer=self.layer,
                    tool_name="ontrack.auth_static",
                    check_id=self.check_id,
                    verification_mode=self.verification_mode,
                    summary="Static auth scan completed with no static anti-patterns matched (runtime authz still required).",
                    raw_output="Checked weak password hashing, JWT verify_signature, and unprotected admin routes.",
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=evidence_records,
            findings=findings,
        )


class DockerInfrastructureCheck:
    """Layer 7: Inspect Dockerfiles and docker-compose configs for container hardening."""

    check_id = "infra.docker_config_audit"
    name = "Dockerfile & Compose Hardening Inspection"
    layer = EngineeringLayer.HOSTING_CLOUD
    verification_mode = VerificationMode.CONFIG_INSPECTION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(
            a.kind in {"dockerfile", "docker_compose"} for a in profile.infra_artifacts
        )

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        evidence_records: list[EvidenceRecord] = []

        for art in ctx.profile.infra_artifacts:
            if art.kind == "dockerfile":
                fpath = ctx.root_path / art.path
                try:
                    raw = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                lines = raw.splitlines()
                users: list[str] = []
                has_healthcheck = False
                latest_lines: list[tuple[int, str]] = []

                for lineno, line in enumerate(lines, start=1):
                    stripped = line.strip()
                    upper = stripped.upper()
                    if upper.startswith("USER "):
                        users.append(stripped.split(None, 1)[1].strip())
                    elif upper.startswith("HEALTHCHECK "):
                        has_healthcheck = True
                    elif upper.startswith("FROM "):
                        tokens = stripped.split()
                        img = tokens[2] if len(tokens) >= 3 and tokens[1].startswith("--platform=") else (tokens[1] if len(tokens) >= 2 else "")
                        if img and (img.endswith(":latest") or ":" not in img):
                            latest_lines.append((lineno, stripped))

                ev_id = ctx.next_evidence_id()
                evidence_records.append(
                    EvidenceRecord.create(
                        evidence_id=ev_id,
                        layer=self.layer,
                        tool_name="ontrack.docker_inspector",
                        check_id=self.check_id,
                        verification_mode=self.verification_mode,
                        summary=f"Inspected Dockerfile '{art.path}' (users={users or ['root (default)']}, healthcheck={has_healthcheck}).",
                        raw_output=raw,
                        structured_data={
                            "file": art.path,
                            "users": users,
                            "has_healthcheck": has_healthcheck,
                            "unpinned_base_images": latest_lines,
                        },
                        locations=[AffectedLocation(file_path=art.path)],
                    )
                )

                effective_user = users[-1].lower() if users else "root"
                if effective_user in {"root", "0", "0:0"} and ctx.get_param(self.layer, "disallow_root_container", True):
                    findings.append(
                        Finding(
                            finding_id=ctx.next_finding_id(),
                            rule_id="INFRA-001",
                            layer=self.layer,
                            title=f"Container runs as root in {art.path}",
                            severity=Severity.HIGH,
                            description=(
                                f"Dockerfile '{art.path}' does not switch to a non-root USER "
                                f"(effective user: {effective_user}). Running containers as root "
                                "increases blast radius on container escape."
                            ),
                            evidence_ids=[ev_id],
                            affected_locations=[AffectedLocation(file_path=art.path)],
                            reproduction_steps=[f"Inspect USER instructions in {art.path}."],
                            recommendation="Create and switch to a dedicated non-root user (e.g., `USER appuser`).",
                        )
                    )

                if not has_healthcheck and ctx.get_param(self.layer, "require_healthcheck", True):
                    findings.append(
                        Finding(
                            finding_id=ctx.next_finding_id(),
                            rule_id="INFRA-002",
                            layer=self.layer,
                            title=f"Missing HEALTHCHECK instruction in {art.path}",
                            severity=Severity.MEDIUM,
                            description=(
                                f"Dockerfile '{art.path}' defines no HEALTHCHECK instruction, "
                                "limiting container orchestrators from detecting unhealthy processes."
                            ),
                            evidence_ids=[ev_id],
                            affected_locations=[AffectedLocation(file_path=art.path)],
                            reproduction_steps=[f"Search {art.path} for HEALTHCHECK directive."],
                            recommendation="Add a HEALTHCHECK command probing the service's health endpoint.",
                        )
                    )

                if latest_lines and ctx.get_param(self.layer, "disallow_latest_tag", True):
                    findings.append(
                        Finding(
                            finding_id=ctx.next_finding_id(),
                            rule_id="INFRA-003",
                            layer=self.layer,
                            title=f"Unpinned container base image tag in {art.path}",
                            severity=Severity.MEDIUM,
                            description=(
                                f"Dockerfile '{art.path}' uses an unpinned or ':latest' base image, "
                                "which compromises build reproducibility."
                            ),
                            evidence_ids=[ev_id],
                            affected_locations=[
                                AffectedLocation(file_path=art.path, line_start=ln)
                                for ln, _ in latest_lines
                            ],
                            reproduction_steps=[f"Inspect FROM line(s) in {art.path}."],
                            recommendation="Pin base images to an explicit minor version or immutable SHA256 digest.",
                        )
                    )

            elif art.kind == "docker_compose":
                fpath = ctx.root_path / art.path
                try:
                    raw = fpath.read_text(encoding="utf-8", errors="replace")
                    parsed = yaml.safe_load(raw) or {}
                except Exception:
                    continue
                services = parsed.get("services", {}) if isinstance(parsed, dict) else {}
                if not isinstance(services, dict):
                    continue

                missing_limits: list[str] = []
                for svc_name, svc_cfg in services.items():
                    if not isinstance(svc_cfg, dict):
                        continue
                    deploy_limits = (
                        svc_cfg.get("deploy", {}).get("resources", {}).get("limits")
                        if isinstance(svc_cfg.get("deploy"), dict)
                        else None
                    )
                    has_limits = bool(
                        deploy_limits or svc_cfg.get("mem_limit") or svc_cfg.get("cpus")
                    )
                    if not has_limits:
                        missing_limits.append(str(svc_name))

                ev_id = ctx.next_evidence_id()
                evidence_records.append(
                    EvidenceRecord.create(
                        evidence_id=ev_id,
                        layer=self.layer,
                        tool_name="ontrack.compose_inspector",
                        check_id=self.check_id,
                        verification_mode=self.verification_mode,
                        summary=f"Inspected Compose file '{art.path}' ({len(services)} services, {len(missing_limits)} without resource limits).",
                        raw_output=raw,
                        structured_data={
                            "file": art.path,
                            "services": list(services.keys()),
                            "missing_resource_limits": missing_limits,
                        },
                        locations=[AffectedLocation(file_path=art.path)],
                    )
                )

                if missing_limits and ctx.get_param(self.layer, "require_resource_limits", True):
                    findings.append(
                        Finding(
                            finding_id=ctx.next_finding_id(),
                            rule_id="INFRA-004",
                            layer=self.layer,
                            title=f"Compose services missing CPU/memory resource limits in {art.path}",
                            severity=Severity.HIGH,
                            description=(
                                f"Service(s) {', '.join(missing_limits)} in '{art.path}' do not define "
                                "memory or CPU limits, risking host exhaustion under traffic spikes or leaks."
                            ),
                            evidence_ids=[ev_id],
                            affected_locations=[
                                AffectedLocation(
                                    file_path=art.path,
                                    config_key=f"services.{svc}",
                                )
                                for svc in missing_limits
                            ],
                            reproduction_steps=[f"Inspect service definitions in {art.path}."],
                            recommendation="Configure `deploy.resources.limits` (memory and cpus) or `mem_limit` for every service.",
                        )
                    )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=evidence_records,
            findings=findings,
        )


class GitHubActionsCICDCheck:
    """Layer 8: Inspect CI/CD workflows (e.g. deploying without running tests)."""

    check_id = "cicd.workflow_audit"
    name = "CI/CD Workflow & Test Gate Inspection"
    layer = EngineeringLayer.CICD_VERSION_CONTROL
    verification_mode = VerificationMode.CONFIG_INSPECTION

    _TEST_KEYWORDS = ("pytest", "unittest", "npm test", "pnpm test", "vitest", "jest", "go test", "cargo test")
    _DEPLOY_KEYWORDS = ("deploy", "release", "kubectl apply", "terraform apply", "docker push", "publish")

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        workflows = [
            a.path for a in ctx.profile.infra_artifacts if a.kind in {"github_actions", "gitlab_ci"}
        ]
        evidence_records: list[EvidenceRecord] = []
        findings: list[Finding] = []

        if not workflows:
            ev_id = ctx.next_evidence_id()
            evidence_records.append(
                EvidenceRecord.create(
                    evidence_id=ev_id,
                    layer=self.layer,
                    tool_name="ontrack.cicd_inspector",
                    check_id=self.check_id,
                    verification_mode=self.verification_mode,
                    summary="No CI/CD workflow files found (.github/workflows/* or .gitlab-ci.yml).",
                    raw_output="Checked .github/workflows/ and .gitlab-ci.yml; none found.",
                )
            )
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="CICD-001",
                    layer=self.layer,
                    title="No automated CI/CD workflow detected",
                    severity=Severity.MEDIUM,
                    description=(
                        "No GitHub Actions or GitLab CI configuration was found. Automated build and "
                        "test verification on pull requests cannot be guaranteed."
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=["Check repository for .github/workflows/ directory."],
                    recommendation="Add a CI workflow that runs linting, security scans, and the test suite on every PR.",
                )
            )
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                evidence=evidence_records,
                findings=findings,
            )

        for rel in workflows:
            fpath = ctx.root_path / rel
            try:
                raw = fpath.read_text(encoding="utf-8", errors="replace")
                parsed = yaml.safe_load(raw) or {}
            except Exception as exc:
                ev_id = ctx.next_evidence_id()
                evidence_records.append(
                    EvidenceRecord.create(
                        evidence_id=ev_id,
                        layer=self.layer,
                        tool_name="ontrack.cicd_inspector",
                        check_id=self.check_id,
                        verification_mode=self.verification_mode,
                        summary=f"Failed to parse workflow YAML '{rel}': {exc}",
                        raw_output=str(exc),
                        locations=[AffectedLocation(file_path=rel)],
                    )
                )
                continue

            jobs = parsed.get("jobs", {}) if isinstance(parsed, dict) else {}
            if not isinstance(jobs, dict):
                continue

            test_jobs: set[str] = set()
            deploy_jobs: list[tuple[str, list[str], bool]] = []

            for job_id, job_cfg in jobs.items():
                if not isinstance(job_cfg, dict):
                    continue
                job_blob = yaml.safe_dump(job_cfg).lower()
                has_test_step = any(kw in job_blob for kw in self._TEST_KEYWORDS)
                if has_test_step or "test" in str(job_id).lower():
                    if has_test_step:
                        test_jobs.add(str(job_id))

                is_deploy = (
                    any(kw in str(job_id).lower() for kw in ("deploy", "release", "publish"))
                    or any(kw in job_blob for kw in self._DEPLOY_KEYWORDS)
                )
                if is_deploy:
                    needs_raw = job_cfg.get("needs", [])
                    needs = [needs_raw] if isinstance(needs_raw, str) else list(needs_raw or [])
                    deploy_jobs.append((str(job_id), [str(n) for n in needs], has_test_step))

            ev_id = ctx.next_evidence_id()
            evidence_records.append(
                EvidenceRecord.create(
                    evidence_id=ev_id,
                    layer=self.layer,
                    tool_name="ontrack.cicd_inspector",
                    check_id=self.check_id,
                    verification_mode=self.verification_mode,
                    summary=f"Inspected workflow '{rel}': {len(jobs)} job(s), test_jobs={sorted(test_jobs)}, deploy_jobs={[d[0] for d in deploy_jobs]}.",
                    raw_output=raw,
                    structured_data={
                        "workflow": rel,
                        "jobs": list(jobs.keys()),
                        "test_jobs": sorted(test_jobs),
                        "deploy_jobs": [d[0] for d in deploy_jobs],
                    },
                    locations=[AffectedLocation(file_path=rel)],
                )
            )

            for job_id, needs, runs_tests_inline in deploy_jobs:
                gated_by_test_job = any(dep in test_jobs for dep in needs)
                if not runs_tests_inline and not gated_by_test_job:
                    findings.append(
                        Finding(
                            finding_id=ctx.next_finding_id(),
                            rule_id="CICD-002",
                            layer=self.layer,
                            title=f"Deployment job '{job_id}' deploys without running the test suite",
                            severity=Severity.HIGH,
                            description=(
                                f"Workflow '{rel}' defines deployment job '{job_id}' that neither executes "
                                "tests directly nor depends (`needs:`) on a test job."
                            ),
                            evidence_ids=[ev_id],
                            affected_locations=[
                                AffectedLocation(file_path=rel, config_key=f"jobs.{job_id}")
                            ],
                            reproduction_steps=[
                                f"Inspect job '{job_id}' and its `needs` / `steps` in {rel}."
                            ],
                            recommendation=(
                                "Gate deployment jobs behind a mandatory test job using `needs: [test]` "
                                "and require environment approval for production deployments."
                            ),
                        )
                    )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=evidence_records,
            findings=findings,
        )


class SecurityStaticCheck:
    """Layer 9: Deterministic secret detection and unsafe code sink inspection."""

    check_id = "security.static_secrets_and_sinks"
    name = "Static Secret Exposure & Unsafe Code Sink Scanner"
    layer = EngineeringLayer.SECURITY
    verification_mode = VerificationMode.STATIC_ANALYSIS

    _SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
        (
            "SEC-001",
            "Potential AWS Access Key ID hardcoded in source",
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        ),
        (
            "SEC-002",
            "Potential Stripe live secret key hardcoded in source",
            re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"),
        ),
        (
            "SEC-003",
            "Potential GitHub personal access token hardcoded in source",
            re.compile(r"\bghp_[0-9a-zA-Z]{20,}\b"),
        ),
        (
            "SEC-004",
            "Hardcoded secret, token, or password literal in source",
            re.compile(
                r"""\b(?:API_KEY|SECRET_KEY|JWT_SECRET|DB_PASSWORD|DATABASE_PASSWORD|PRIVATE_KEY|ACCESS_TOKEN)\s*=\s*["']([^"'\s]{10,})["']""",
                re.IGNORECASE,
            ),
        ),
    )

    _SQL_FSTRING_RE = re.compile(
        r"""execute\(\s*f(["'])(?:(?!\1).)*\b(?:SELECT|INSERT|UPDATE|DELETE)\b(?:(?!\1).)*\{[^}]+\}""",
        re.IGNORECASE,
    )

    _PLACEHOLDER_HINTS = ("changeme", "example", "placeholder", "your_", "dummy", "xxx", "replace_me")

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        evidence_records: list[EvidenceRecord] = []
        scanned_files = 0

        text_suffixes = (".py", ".js", ".ts", ".tsx", ".jsx", ".yml", ".yaml", ".env", ".json", ".toml", ".sh")
        for path in _iter_project_files(ctx.root_path, text_suffixes):
            rel = path.relative_to(ctx.root_path).as_posix()
            name_lower = path.name.lower()
            if _is_test_rel(rel) or name_lower in {".env.example", ".env.template", ".env.sample"}:
                continue
            try:
                if path.stat().st_size > 500_000:
                    continue
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned_files += 1
            lines = content.splitlines()

            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue

                for rule_id, title, pattern in self._SECRET_PATTERNS:
                    match = pattern.search(line)
                    if not match:
                        continue
                    captured = (match.group(1) if match.lastindex else match.group(0)).lower()
                    if any(hint in captured for hint in self._PLACEHOLDER_HINTS):
                        continue
                    redacted = line.strip()[:120]
                    ev_id = ctx.next_evidence_id()
                    evidence_records.append(
                        EvidenceRecord.create(
                            evidence_id=ev_id,
                            layer=self.layer,
                            tool_name="ontrack.secret_scanner",
                            check_id=self.check_id,
                            verification_mode=self.verification_mode,
                            summary=f"{title} in {rel}:{lineno}",
                            raw_output=f"{rel}:{lineno}: {redacted}",
                            locations=[AffectedLocation(file_path=rel, line_start=lineno)],
                        )
                    )
                    findings.append(
                        Finding(
                            finding_id=ctx.next_finding_id(),
                            rule_id=rule_id,
                            layer=self.layer,
                            title=title,
                            severity=Severity.CRITICAL,
                            description=(
                                f"Detected a hardcoded credential or secret literal at {rel}:{lineno}. "
                                "Secrets committed to source control can be extracted by anyone with repository access."
                            ),
                            evidence_ids=[ev_id],
                            affected_locations=[AffectedLocation(file_path=rel, line_start=lineno)],
                            reproduction_steps=[f"Inspect {rel} at line {lineno}."],
                            recommendation=(
                                "Revoke and rotate the exposed credential immediately, remove it from Git history, "
                                "and load secrets from environment variables or a secret manager."
                            ),
                        )
                    )

                if path.suffix.lower() == ".py":
                    if self._SQL_FSTRING_RE.search(line):
                        ev_id = ctx.next_evidence_id()
                        evidence_records.append(
                            EvidenceRecord.create(
                                evidence_id=ev_id,
                                layer=self.layer,
                                tool_name="ontrack.sast_patterns",
                                check_id=self.check_id,
                                verification_mode=self.verification_mode,
                                summary=f"Potential SQL injection via f-string query at {rel}:{lineno}",
                                raw_output=f"{rel}:{lineno}: {line.strip()}",
                                locations=[AffectedLocation(file_path=rel, line_start=lineno)],
                            )
                        )
                        findings.append(
                            Finding(
                                finding_id=ctx.next_finding_id(),
                                rule_id="SEC-005",
                                layer=self.layer,
                                title="Potential SQL injection via interpolated SQL query",
                                severity=Severity.CRITICAL,
                                description=(
                                    f"A formatted string is interpolated directly into a SQL execute() call at {rel}:{lineno}."
                                ),
                                evidence_ids=[ev_id],
                                affected_locations=[AffectedLocation(file_path=rel, line_start=lineno)],
                                reproduction_steps=[f"Inspect SQL execution at {rel}:{lineno}."],
                                recommendation="Use parameterized queries or ORM bind parameters instead of string interpolation.",
                            )
                        )

            if path.suffix.lower() == ".py":
                try:
                    tree = ast.parse(content, filename=str(path))
                except SyntaxError:
                    tree = None
                if tree is not None:
                    for node in ast.walk(tree):
                        if not isinstance(node, ast.Call):
                            continue
                        call_lineno = getattr(node, "lineno", 1)
                        raw_line = lines[call_lineno - 1].strip() if 1 <= call_lineno <= len(lines) else ""
                        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                            ev_id = ctx.next_evidence_id()
                            evidence_records.append(
                                EvidenceRecord.create(
                                    evidence_id=ev_id,
                                    layer=self.layer,
                                    tool_name="ontrack.ast_sast",
                                    check_id=self.check_id,
                                    verification_mode=self.verification_mode,
                                    summary=f"Dynamic {node.func.id}() call at {rel}:{call_lineno}",
                                    raw_output=f"{rel}:{call_lineno}: {raw_line}",
                                    locations=[AffectedLocation(file_path=rel, line_start=call_lineno)],
                                )
                            )
                            findings.append(
                                Finding(
                                    finding_id=ctx.next_finding_id(),
                                    rule_id="SEC-007",
                                    layer=self.layer,
                                    title="Unsafe dynamic code execution via eval()/exec()",
                                    severity=Severity.HIGH,
                                    description=(
                                        f"Dynamic code execution detected at {rel}:{call_lineno}. "
                                        "Untrusted input reaching eval/exec results in RCE."
                                    ),
                                    evidence_ids=[ev_id],
                                    affected_locations=[AffectedLocation(file_path=rel, line_start=call_lineno)],
                                    reproduction_steps=[f"Inspect {node.func.id}() call at {rel}:{call_lineno}."],
                                    recommendation="Replace eval/exec with safe parsers such as json.loads or ast.literal_eval.",
                                )
                            )
                        elif (
                            isinstance(node.func, ast.Attribute)
                            and isinstance(node.func.value, ast.Name)
                            and node.func.value.id == "subprocess"
                            and node.func.attr in {"run", "Popen", "call", "check_output", "check_call"}
                        ):
                            has_shell_true = any(
                                kw.arg == "shell"
                                and isinstance(kw.value, ast.Constant)
                                and kw.value.value is True
                                for kw in node.keywords
                            )
                            if has_shell_true:
                                ev_id = ctx.next_evidence_id()
                                evidence_records.append(
                                    EvidenceRecord.create(
                                        evidence_id=ev_id,
                                        layer=self.layer,
                                        tool_name="ontrack.ast_sast",
                                        check_id=self.check_id,
                                        verification_mode=self.verification_mode,
                                        summary=f"subprocess.{node.func.attr} invoked with shell=True at {rel}:{call_lineno}",
                                        raw_output=f"{rel}:{call_lineno}: {raw_line}",
                                        locations=[AffectedLocation(file_path=rel, line_start=call_lineno)],
                                    )
                                )
                                findings.append(
                                    Finding(
                                        finding_id=ctx.next_finding_id(),
                                        rule_id="SEC-006",
                                        layer=self.layer,
                                        title="Command execution with shell=True",
                                        severity=Severity.HIGH,
                                        description=(
                                            f"subprocess.{node.func.attr} is called with shell=True at {rel}:{call_lineno}, "
                                            "increasing command injection risk."
                                        ),
                                        evidence_ids=[ev_id],
                                        affected_locations=[AffectedLocation(file_path=rel, line_start=call_lineno)],
                                        reproduction_steps=[f"Inspect subprocess invocation at {rel}:{call_lineno}."],
                                        recommendation="Pass command arguments as a list with shell=False.",
                                    )
                                )

        summary_ev_id = ctx.next_evidence_id()
        evidence_records.insert(
            0,
            EvidenceRecord.create(
                evidence_id=summary_ev_id,
                layer=self.layer,
                tool_name="ontrack.security_static",
                check_id=self.check_id,
                verification_mode=self.verification_mode,
                summary=f"Scanned {scanned_files} file(s) for hardcoded secrets and unsafe sinks; found {len(findings)} issue(s).",
                raw_output=f"Files scanned: {scanned_files}\nFindings: {len(findings)}",
                structured_data={"scanned_files": scanned_files, "finding_count": len(findings)},
            ),
        )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=evidence_records,
            findings=findings,
        )


class ErrorLoggingStaticCheck:
    """Layer 11: Inspect exception handling and sensitive-data logging via Python AST."""

    check_id = "observability.error_handling_static"
    name = "Static Exception Handling & Logging Hygiene Check"
    layer = EngineeringLayer.ERROR_TRACKING_LOGS
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(stat.language == "Python" for stat in profile.languages)

    def run(self, ctx: CheckContext) -> CheckResult:
        swallowed: list[AffectedLocation] = []
        scanned = 0

        for path in _iter_project_files(ctx.root_path, (".py",)):
            rel = path.relative_to(ctx.root_path).as_posix()
            if _is_test_rel(rel):
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
            except SyntaxError:
                continue
            scanned += 1
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler):
                    if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                        swallowed.append(
                            AffectedLocation(
                                file_path=rel,
                                line_start=node.lineno,
                                line_end=getattr(node, "end_lineno", node.lineno),
                            )
                        )

        ev_id = ctx.next_evidence_id()
        raw_lines = [f"{loc.file_path}:{loc.line_start}" for loc in swallowed]
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.ast_error_inspector",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=f"Analyzed {scanned} Python file(s) for swallowed exceptions; found {len(swallowed)} occurrence(s).",
            raw_output="\n".join(raw_lines) if raw_lines else "No swallowed `except: pass` blocks found.",
            structured_data={"files_scanned": scanned, "swallowed_count": len(swallowed)},
            locations=swallowed,
        )

        findings: list[Finding] = []
        if swallowed and ctx.get_param(self.layer, "detect_swallowed_exceptions", True):
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="OBS-001",
                    layer=self.layer,
                    title="Exceptions silently swallowed without logging",
                    severity=Severity.MEDIUM,
                    description=(
                        f"Found {len(swallowed)} `except ...: pass` block(s) that suppress exceptions "
                        "without logging diagnostic context, making production failures difficult to diagnose."
                    ),
                    evidence_ids=[ev_id],
                    affected_locations=swallowed,
                    reproduction_steps=[
                        f"Inspect exception handler at {swallowed[0].file_path}:{swallowed[0].line_start}."
                    ],
                    recommendation=(
                        "Log exceptions with structured context (including request/trace IDs) or handle "
                        "specific expected exceptions explicitly."
                    ),
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=[evidence],
            findings=findings,
        )


class MonitoringConfigCheck:
    """Layer 12: Inspect Prometheus / Alertmanager configs for metrics without alert rules."""

    check_id = "monitoring.config_audit"
    name = "Monitoring & Alerting Configuration Check"
    layer = EngineeringLayer.MONITORING_ALERTS
    verification_mode = VerificationMode.CONFIG_INSPECTION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(a.kind == "monitoring_config" for a in profile.infra_artifacts)

    def run(self, ctx: CheckContext) -> CheckResult:
        evidence_records: list[EvidenceRecord] = []
        findings: list[Finding] = []

        for art in ctx.profile.infra_artifacts:
            if art.kind != "monitoring_config":
                continue
            fpath = ctx.root_path / art.path
            try:
                raw = fpath.read_text(encoding="utf-8", errors="replace")
                parsed = yaml.safe_load(raw) or {}
            except Exception:
                continue
            if not isinstance(parsed, dict):
                continue

            has_scrape = "scrape_configs" in parsed
            has_rules = bool(parsed.get("rule_files"))
            has_alerting = bool(parsed.get("alerting"))

            ev_id = ctx.next_evidence_id()
            evidence_records.append(
                EvidenceRecord.create(
                    evidence_id=ev_id,
                    layer=self.layer,
                    tool_name="ontrack.monitoring_inspector",
                    check_id=self.check_id,
                    verification_mode=self.verification_mode,
                    summary=f"Inspected monitoring config '{art.path}' (scrape={has_scrape}, rules={has_rules}, alerting={has_alerting}).",
                    raw_output=raw,
                    locations=[AffectedLocation(file_path=art.path)],
                )
            )

            if has_scrape and not (has_rules or has_alerting):
                findings.append(
                    Finding(
                        finding_id=ctx.next_finding_id(),
                        rule_id="MON-001",
                        layer=self.layer,
                        title=f"Metrics scraping configured without alert rules in {art.path}",
                        severity=Severity.MEDIUM,
                        description=(
                            f"'{art.path}' defines Prometheus scrape_configs but has no `rule_files` "
                            "or `alerting` configuration to notify operators when thresholds are breached."
                        ),
                        evidence_ids=[ev_id],
                        affected_locations=[AffectedLocation(file_path=art.path)],
                        reproduction_steps=[f"Inspect {art.path} for rule_files and alerting sections."],
                        recommendation="Define alerting rules (CPU, memory, latency, error rate) and connect Alertmanager.",
                    )
                )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=evidence_records,
            findings=findings,
        )


class TestSuiteDiscoveryCheck:
    """Layer 13: Discover test suites and count automated test cases via AST."""

    check_id = "testing.suite_discovery"
    name = "Test Suite & Test Case Inventory"
    layer = EngineeringLayer.TESTING
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        test_files = ctx.profile.test_files
        test_case_count = 0

        for rel in test_files:
            fpath = ctx.root_path / rel
            if fpath.suffix.lower() == ".py":
                try:
                    tree = ast.parse(fpath.read_text(encoding="utf-8", errors="replace"))
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                            test_case_count += 1
                except (SyntaxError, OSError):
                    continue
            else:
                try:
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                    test_case_count += len(re.findall(r"\b(?:test|it)\s*\(", text))
                except OSError:
                    continue

        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.test_inventory",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=f"Discovered {len(test_files)} test file(s) containing {test_case_count} test case(s).",
            raw_output="\n".join(test_files) if test_files else "No test files discovered.",
            structured_data={
                "test_files": test_files,
                "test_file_count": len(test_files),
                "test_case_count": test_case_count,
            },
        )

        findings: list[Finding] = []
        if not test_files or test_case_count == 0:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="TEST-001",
                    layer=self.layer,
                    title="No automated tests discovered in project",
                    severity=Severity.HIGH,
                    description=(
                        "The project contains no recognizable automated unit, integration, or E2E test cases. "
                        "Changes and remediations cannot be regression-tested safely."
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=["Inspect repository for tests/ directory or test_*.py / *.test.ts files."],
                    recommendation=(
                        "Add automated unit and integration tests covering critical workflows "
                        "and execute them in CI."
                    ),
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            evidence=[evidence],
            findings=findings,
        )


def get_default_checks() -> list:
    """Return the default Phase 1 deterministic static & config check registry."""
    return [
        SystemDesignDocsCheck(),
        PythonDependencyGraphCheck(),
        BackendStaticCheck(),
        DatabaseStaticCheck(),
        AuthStaticCheck(),
        DockerInfrastructureCheck(),
        GitHubActionsCICDCheck(),
        SecurityStaticCheck(),
        ErrorLoggingStaticCheck(),
        MonitoringConfigCheck(),
        TestSuiteDiscoveryCheck(),
    ]
