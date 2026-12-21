"""Phase 7 Hosting, Cloud, IaC, Environment Variable, and Deployment/Rollback Verification Engine (Layer 7)."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any

import httpx
import yaml

from ontrack.devops.models import (
    CloudAuditResult,
    CloudSnapshot,
    EnvVarAudit,
    HostingAuditResult,
    InfraIssue,
    RollbackVerificationResult,
)
from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.testing.api_engine import _discover_fastapi_asgi_target

_PY_ENV_RE = re.compile(
    r"""(?:os\.environ(?:\.get)?\s*[\[\(]\s*|os\.getenv\s*\(\s*)["']([A-Z][A-Z0-9_]{2,})["']"""
)
_JS_ENV_RE = re.compile(r"""process\.env\.([A-Z][A-Z0-9_]{2,})""")
_DOTENV_LINE_RE = re.compile(r"""^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=""")
_IGNORED_SYS_VARS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "PWD",
        "SHELL",
        "TERM",
        "LANG",
        "PYTHONPATH",
        "PYTHONDONTWRITEBYTECODE",
        "VIRTUAL_ENV",
        "CI",
        "NODE_ENV",
        "PORT",
        "HOST",
        "COLUMNS",
        "LINES",
        "TEMP",
        "TMP",
    }
)
_ROLLBACK_RE = re.compile(
    r"\b(?:rollout\s+undo|helm\s+rollback|rollback|blue[-_ ]?green|canary|maxUnavailable)\b",
    re.IGNORECASE,
)


def _is_test_rel(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "spec", "benchmarks"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py")


class CloudConfigInspector:
    """
    Authorized read-only cloud environment inspector.

    Local source code cannot prove remote cloud configuration. Returns `connected=False`
    honestly unless a read-only CloudSnapshot (or live read-only cloud integration) is provided.
    """

    def inspect(self, snapshot: CloudSnapshot | None = None) -> CloudAuditResult:
        if snapshot is None:
            return CloudAuditResult(
                connected=False,
                provider=None,
                skip_reason=(
                    "No authorized read-only cloud integration or CloudSnapshot provided. "
                    "Local files cannot verify live cloud account IAM, networking, or DR state."
                ),
            )

        issues: list[InfraIssue] = []
        if snapshot.iam_wildcard_policies:
            issues.append(
                InfraIssue(
                    rule_id="CLOUD-001",
                    severity="critical",
                    category="cloud",
                    title=f"Over-privileged wildcard IAM policies detected on {snapshot.provider.upper()}",
                    description=f"Roles/policies with wildcard permissions: {', '.join(snapshot.iam_wildcard_policies)}.",
                    recommendation="Scope IAM policies to least-privilege actions and explicit resource ARNs.",
                )
            )
        if snapshot.public_storage_buckets:
            issues.append(
                InfraIssue(
                    rule_id="CLOUD-002",
                    severity="critical",
                    category="cloud",
                    title=f"Publicly accessible cloud storage buckets on {snapshot.provider.upper()}",
                    description=f"Public buckets detected: {', '.join(snapshot.public_storage_buckets)}.",
                    recommendation="Enable Block Public Access and restrict bucket policies to private service principals.",
                )
            )
        if snapshot.unencrypted_databases:
            issues.append(
                InfraIssue(
                    rule_id="CLOUD-003",
                    severity="high",
                    category="cloud",
                    title=f"Unencrypted cloud databases on {snapshot.provider.upper()}",
                    description=f"Databases without encryption at rest: {', '.join(snapshot.unencrypted_databases)}.",
                    recommendation="Enable KMS encryption at rest on all production database instances and snapshots.",
                )
            )
        if not snapshot.multi_az_enabled:
            issues.append(
                InfraIssue(
                    rule_id="CLOUD-004",
                    severity="medium",
                    category="cloud",
                    title=f"Multi-AZ redundancy disabled on {snapshot.provider.upper()} deployment",
                    description="Cloud production workload runs in a single availability zone, creating a single point of failure.",
                    recommendation="Enable Multi-AZ deployment across at least two availability zones.",
                )
            )
        if not snapshot.automated_backups_enabled:
            issues.append(
                InfraIssue(
                    rule_id="CLOUD-004",
                    severity="high",
                    category="cloud",
                    title=f"Automated cloud backups disabled on {snapshot.provider.upper()}",
                    description="Managed database/storage instances do not have automated backup retention enabled.",
                    recommendation="Enable automated point-in-time recovery and cross-region disaster recovery snapshots.",
                )
            )
        if not snapshot.secret_manager_used:
            issues.append(
                InfraIssue(
                    rule_id="CLOUD-004",
                    severity="medium",
                    category="cloud",
                    title=f"Cloud secret manager not configured on {snapshot.provider.upper()}",
                    description="Production secrets are not managed via a dedicated cloud secret store (Secrets Manager / KMS / Key Vault).",
                    recommendation="Migrate runtime credentials into managed secret storage with automated rotation.",
                )
            )

        return CloudAuditResult(
            connected=True,
            provider=snapshot.provider,
            issues=issues,
        )


class DeploymentRollbackVerifier:
    """Verifies rollback procedures and simulates repeated service startup/health-check restarts."""

    def verify_rollback_config(self, project_root: Path) -> tuple[bool, list[str], bool]:
        """Return (has_rollback_procedure, evidence_files, has_deploy_artifacts)."""
        root = project_root.resolve()
        evidence: list[str] = []
        has_deploy_artifacts = False

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                lower = fname.lower()
                if lower in {"dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml"} or lower.endswith(".tf"):
                    has_deploy_artifacts = True
                if any(seg in rel.lower().split("/") for seg in ("k8s", "kubernetes", "helm", "manifests")):
                    has_deploy_artifacts = True

                if fpath.suffix.lower() not in {".yml", ".yaml", ".sh", ".ps1", ".md", ".tf", ""} and lower != "makefile":
                    continue
                try:
                    if fpath.stat().st_size > 300_000:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if _ROLLBACK_RE.search(text):
                    evidence.append(rel)

        return bool(evidence), sorted(set(evidence)), has_deploy_artifacts

    def simulate_restarts_asgi(
        self,
        asgi_app: Any,
        *,
        health_paths: tuple[str, ...] = ("/health", "/healthz", "/ready", "/ping"),
        cycles: int = 2,
    ) -> tuple[bool, int, str | None, list[InfraIssue]]:
        """Enter/exit ASGI lifespan repeatedly to verify clean restarts and health endpoint availability."""
        from fastapi.testclient import TestClient

        passed_cycles = 0
        detected_health: str | None = None
        issues: list[InfraIssue] = []

        for cycle in range(1, max(1, cycles) + 1):
            try:
                with TestClient(asgi_app, raise_server_exceptions=False) as client:
                    if detected_health is None:
                        for candidate in health_paths:
                            r = client.get(candidate)
                            if 200 <= r.status_code < 300:
                                detected_health = candidate
                                break
                    if detected_health is not None:
                        r = client.get(detected_health)
                        if 200 <= r.status_code < 300:
                            passed_cycles += 1
                        else:
                            issues.append(
                                InfraIssue(
                                    rule_id="INFRA-013",
                                    severity="high",
                                    category="rollback",
                                    title=f"Health endpoint '{detected_health}' failed on restart cycle #{cycle} (HTTP {r.status_code})",
                                    description="Simulated service restart produced a non-2xx health response.",
                                    recommendation="Ensure startup/shutdown lifespans cleanly release and re-acquire resources.",
                                )
                            )
                    else:
                        issues.append(
                            InfraIssue(
                                rule_id="INFRA-013",
                                severity="medium",
                                category="rollback",
                                title="No healthy /health or /healthz endpoint responded 2xx during restart simulation",
                                description=f"Probed {', '.join(health_paths)} during restart cycle #{cycle}; none returned 2xx.",
                                recommendation="Expose a lightweight `/health` or `/healthz` endpoint for orchestrator liveness/readiness probes.",
                            )
                        )
                        break
            except Exception as exc:
                issues.append(
                    InfraIssue(
                        rule_id="INFRA-013",
                        severity="high",
                        category="rollback",
                        title=f"Application failed during simulated restart cycle #{cycle}",
                        description=f"Restart exception: {exc}",
                        recommendation="Fix lifespan initialization/shutdown errors to support zero-downtime restarts and rollbacks.",
                    )
                )
                break

        return True, passed_cycles, detected_health, issues

    def verify(
        self,
        project_root: Path,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
    ) -> RollbackVerificationResult:
        root = project_root.resolve()
        has_rb, rb_evidence, has_deploy = self.verify_rollback_config(root)
        issues: list[InfraIssue] = []

        if has_deploy and not has_rb:
            issues.append(
                InfraIssue(
                    rule_id="INFRA-012",
                    severity="medium",
                    category="rollback",
                    title="No deployment rollback procedure or strategy detected",
                    description=(
                        "Deployment artifacts exist, but no rollback commands (`kubectl rollout undo`, `helm rollback`, "
                        "rollingUpdate `maxUnavailable`, or blue-green/canary runbook) were found."
                    ),
                    recommendation="Define and test an automated rollback procedure in CI/CD and Kubernetes/Compose configs.",
                )
            )

        if api_url:
            passed = 0
            found_ep: str | None = None
            try:
                with httpx.Client(base_url=api_url, timeout=8.0) as client:
                    for ep in ("/health", "/healthz", "/ready", "/ping"):
                        r = client.get(ep)
                        if 200 <= r.status_code < 300:
                            found_ep = ep
                            passed = 1
                            break
                if found_ep is None:
                    issues.append(
                        InfraIssue(
                            rule_id="INFRA-013",
                            severity="medium",
                            category="rollback",
                            title=f"No 2xx health endpoint found on {api_url}",
                            description="Probed /health, /healthz, /ready, and /ping without a 2xx response.",
                            recommendation="Expose a dedicated health check endpoint for load balancers and rollbacks.",
                        )
                    )
                return RollbackVerificationResult(
                    has_rollback_procedure=has_rb,
                    rollback_evidence=rb_evidence,
                    restart_simulation_executed=True,
                    restart_cycles_passed=passed,
                    health_endpoint=found_ep,
                    issues=issues,
                )
            except Exception as exc:
                return RollbackVerificationResult(
                    has_rollback_procedure=has_rb,
                    rollback_evidence=rb_evidence,
                    restart_simulation_executed=False,
                    skip_reason=f"Could not probe live URL '{api_url}': {exc}",
                    issues=issues,
                )

        target = asgi_app or _discover_fastapi_asgi_target(root)
        if not target or ":" not in target:
            return RollbackVerificationResult(
                has_rollback_procedure=has_rb,
                rollback_evidence=rb_evidence,
                restart_simulation_executed=False,
                skip_reason="No --api-url or FastAPI ASGI app found for restart simulation.",
                issues=issues,
            )

        mod_name, attr_name = target.split(":", 1)
        search_paths = [str(root)]
        if (root / "src").is_dir():
            search_paths.insert(0, str(root / "src"))
        saved_path = list(sys.path)
        saved_modules = dict(sys.modules)
        try:
            for sp in reversed(search_paths):
                if sp not in sys.path:
                    sys.path.insert(0, sp)
            top_pkg = mod_name.split(".")[0]
            for loaded in list(sys.modules):
                if loaded == top_pkg or loaded.startswith(f"{top_pkg}."):
                    del sys.modules[loaded]
            mod = importlib.import_module(mod_name)
            sim_ran, cycles_ok, health_ep, sim_issues = self.simulate_restarts_asgi(
                getattr(mod, attr_name)
            )
            return RollbackVerificationResult(
                has_rollback_procedure=has_rb,
                rollback_evidence=rb_evidence,
                restart_simulation_executed=sim_ran,
                restart_cycles_passed=cycles_ok,
                health_endpoint=health_ep,
                issues=issues + sim_issues,
            )
        except Exception as exc:
            return RollbackVerificationResult(
                has_rollback_procedure=has_rb,
                rollback_evidence=rb_evidence,
                restart_simulation_executed=False,
                skip_reason=f"Restart simulation failed to load '{target}': {exc}",
                issues=issues,
            )
        finally:
            sys.path[:] = saved_path
            for loaded in list(sys.modules):
                if loaded not in saved_modules:
                    del sys.modules[loaded]


class InfraDeploymentAuditor:
    """Comprehensive Phase 7 Hosting, Deployment, IaC, Env-Var, Rollback, and Cloud Auditor."""

    def audit_env_vars(self, project_root: Path) -> EnvVarAudit:
        root = project_root.resolve()
        referenced: set[str] = set()
        declared: set[str] = set()

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                if _is_test_rel(rel):
                    continue
                lower = fname.lower()
                try:
                    if fpath.stat().st_size > 400_000:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

                if fpath.suffix.lower() == ".py":
                    for m in _PY_ENV_RE.finditer(text):
                        var = m.group(1)
                        if var not in _IGNORED_SYS_VARS:
                            referenced.add(var)
                elif fpath.suffix.lower() in {".js", ".ts", ".tsx", ".jsx"}:
                    for m in _JS_ENV_RE.finditer(text):
                        var = m.group(1)
                        if var not in _IGNORED_SYS_VARS:
                            referenced.add(var)
                elif lower in {".env.example", ".env.template", ".env.sample", ".env"}:
                    for line in text.splitlines():
                        dm = _DOTENV_LINE_RE.match(line)
                        if dm:
                            declared.add(dm.group(1))
                elif lower in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
                    try:
                        doc = yaml.safe_load(text) or {}
                    except Exception:
                        continue
                    services = doc.get("services", {}) if isinstance(doc, dict) else {}
                    if isinstance(services, dict):
                        for svc in services.values():
                            if not isinstance(svc, dict):
                                continue
                            env_block = svc.get("environment")
                            if isinstance(env_block, dict):
                                declared.update(str(k) for k in env_block.keys())
                            elif isinstance(env_block, list):
                                for entry in env_block:
                                    declared.add(str(entry).split("=", 1)[0].strip())
                elif fpath.suffix.lower() in {".yml", ".yaml"} and any(
                    seg in rel.lower().split("/") for seg in ("k8s", "kubernetes", "manifests", "helm")
                ):
                    try:
                        for doc in yaml.safe_load_all(text):
                            if not isinstance(doc, dict):
                                continue
                            # Extract env names from containers or ConfigMap data
                            if doc.get("kind") == "ConfigMap" and isinstance(doc.get("data"), dict):
                                declared.update(str(k) for k in doc["data"].keys())
                            spec = doc.get("spec", {}) or {}
                            pod_spec = (
                                spec.get("template", {}).get("spec", {})
                                if isinstance(spec.get("template"), dict)
                                else spec
                            )
                            if isinstance(pod_spec, dict):
                                for c in pod_spec.get("containers", []) or []:
                                    if isinstance(c, dict):
                                        for e in c.get("env", []) or []:
                                            if isinstance(e, dict) and e.get("name"):
                                                declared.add(str(e["name"]))
                    except Exception:
                        continue

        undocumented = sorted(referenced - declared)
        return EnvVarAudit(
            referenced_in_code=sorted(referenced),
            declared_in_configs=sorted(declared),
            undocumented_vars=undocumented,
        )

    def audit_static_infra(self, project_root: Path) -> tuple[int, EnvVarAudit, list[InfraIssue]]:
        root = project_root.resolve()
        files_audited = 0
        issues: list[InfraIssue] = []

        has_dockerfile = False
        has_dockerignore = (root / ".dockerignore").is_file()
        has_k8s_deployment = False
        has_k8s_redundancy = False
        tf_files: list[str] = []
        has_tf_remote_backend = False

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                lower = fname.lower()

                if lower == "dockerfile" or lower.startswith("dockerfile."):
                    has_dockerfile = True
                    files_audited += 1
                    try:
                        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                    except OSError:
                        continue
                    for lineno, line in enumerate(lines, start=1):
                        stripped = line.strip()
                        if re.match(r"^ADD\s+https?://", stripped, re.IGNORECASE):
                            issues.append(
                                InfraIssue(
                                    rule_id="INFRA-007",
                                    severity="high",
                                    category="docker",
                                    title=f"Unverified remote URL fetched via `ADD` in {rel}:{lineno}",
                                    description="Dockerfile `ADD http(s)://...` fetches remote artifacts without SHA-256 verification.",
                                    file_path=rel,
                                    line=lineno,
                                    recommendation="Use `curl -fsSL` with explicit checksum verification and remove temporary archives in the same RUN layer.",
                                )
                            )

                elif fpath.suffix.lower() in {".yml", ".yaml"} and any(
                    seg in rel.lower().split("/") for seg in ("k8s", "kubernetes", "manifests", "helm")
                ):
                    files_audited += 1
                    try:
                        docs = list(yaml.safe_load_all(fpath.read_text(encoding="utf-8", errors="replace")))
                    except Exception:
                        continue
                    for doc in docs:
                        if not isinstance(doc, dict):
                            continue
                        kind = str(doc.get("kind", ""))
                        if kind == "PodDisruptionBudget":
                            has_k8s_redundancy = True
                            continue
                        if kind not in {"Deployment", "StatefulSet"}:
                            continue
                        has_k8s_deployment = True
                        spec = doc.get("spec", {}) or {}
                        pod_spec = spec.get("template", {}).get("spec", {}) if isinstance(spec.get("template"), dict) else {}
                        if isinstance(pod_spec, dict):
                            if pod_spec.get("topologySpreadConstraints") or (
                                isinstance(pod_spec.get("affinity"), dict)
                                and pod_spec["affinity"].get("podAntiAffinity")
                            ):
                                has_k8s_redundancy = True
                            for c in pod_spec.get("containers", []) or []:
                                if not isinstance(c, dict):
                                    continue
                                cname = str(c.get("name", "container"))
                                if not c.get("readinessProbe") or not c.get("livenessProbe"):
                                    issues.append(
                                        InfraIssue(
                                            rule_id="INFRA-009",
                                            severity="high",
                                            category="kubernetes",
                                            title=f"Kubernetes container '{cname}' missing readinessProbe or livenessProbe in {rel}",
                                            description=f"{kind} container '{cname}' omits readiness/liveness probes required for safe rolling updates and self-healing.",
                                            file_path=rel,
                                            recommendation="Define HTTP/TCP `readinessProbe` and `livenessProbe` on every production container.",
                                        )
                                    )

                elif fpath.suffix.lower() == ".tf":
                    files_audited += 1
                    tf_files.append(rel)
                    try:
                        tf_txt = fpath.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    if re.search(r"""backend\s+["'](?!local["'])[a-zA-Z0-9_-]+["']""", tf_txt):
                        has_tf_remote_backend = True

        if has_dockerfile and not has_dockerignore:
            issues.append(
                InfraIssue(
                    rule_id="INFRA-006",
                    severity="medium",
                    category="docker",
                    title="Missing `.dockerignore` alongside Dockerfile",
                    description="Without `.dockerignore`, Docker build contexts may copy `.git`, `.env`, caches, or local secrets into container layers.",
                    file_path="Dockerfile",
                    recommendation="Add a `.dockerignore` excluding `.git`, `.env*`, `venv`, `node_modules`, and test artifacts.",
                )
            )

        if has_k8s_deployment and not has_k8s_redundancy:
            issues.append(
                InfraIssue(
                    rule_id="INFRA-010",
                    severity="medium",
                    category="kubernetes",
                    title="Kubernetes workloads lack PodDisruptionBudget or multi-AZ topology spread",
                    description="Deployments without PDBs or anti-affinity/topologySpreadConstraints risk downtime during node drains or AZ outages.",
                    recommendation="Add a `PodDisruptionBudget` (`minAvailable`) and `topologySpreadConstraints` across availability zones.",
                )
            )

        if tf_files and not has_tf_remote_backend:
            issues.append(
                InfraIssue(
                    rule_id="INFRA-011",
                    severity="medium",
                    category="terraform",
                    title="Terraform configuration uses implicit local state (no remote backend configured)",
                    description=f"Found {len(tf_files)} Terraform file(s) with no remote `backend` block (e.g., S3+DynamoDB, GCS, Terraform Cloud).",
                    file_path=tf_files[0],
                    recommendation="Configure an encrypted remote Terraform backend with state locking for team safety and disaster recovery.",
                )
            )

        env_audit = self.audit_env_vars(root)
        if env_audit.undocumented_vars:
            issues.append(
                InfraIssue(
                    rule_id="INFRA-008",
                    severity="medium",
                    category="env",
                    title=f"{len(env_audit.undocumented_vars)} environment variable(s) referenced in code but undocumented in config templates",
                    description=(
                        f"Undocumented env vars: {', '.join(env_audit.undocumented_vars[:10])}. "
                        "Missing env documentation causes failed deployments across staging and production."
                    ),
                    recommendation="Document all required environment variables in `.env.example` and verify injection in deployment manifests.",
                )
            )

        return files_audited, env_audit, issues

    def audit(
        self,
        project_root: Path,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        cloud_snapshot: CloudSnapshot | None = None,
    ) -> HostingAuditResult:
        root = project_root.resolve()
        files_audited, env_audit, static_issues = self.audit_static_infra(root)
        rollback_res = DeploymentRollbackVerifier().verify(
            root, api_url=api_url, asgi_app=asgi_app
        )
        cloud_res = CloudConfigInspector().inspect(cloud_snapshot)

        ext_avail = [t for t in ("terraform", "kubectl", "checkov", "trivy") if shutil.which(t)]
        ext_unavail = [t for t in ("terraform", "kubectl", "checkov", "trivy") if t not in ext_avail]

        all_issues = static_issues + rollback_res.issues + cloud_res.issues
        return HostingAuditResult(
            project_name=root.name,
            files_audited=files_audited,
            env_audit=env_audit,
            rollback=rollback_res,
            cloud=cloud_res,
            external_tools_available=ext_avail,
            external_tools_unavailable=ext_unavail,
            issues=all_issues,
        )
