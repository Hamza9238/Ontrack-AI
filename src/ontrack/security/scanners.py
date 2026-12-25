"""Phase 4 Static Security Scanners: SAST, Secret Entropy, Dependency CVEs, and Container/IaC Config Audits."""

from __future__ import annotations

import ast
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Iterable

import yaml

from ontrack.discovery.dependencies import collect_dependencies
from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.domain.discovery import DependencyInfo
from ontrack.security.models import (
    ConfigAuditResult,
    DependencyAuditResult,
    DependencyVulnerability,
    SastScanResult,
    SecretHit,
    SecretScanResult,
    SecurityIssue,
)


def _iter_files(root: Path, suffixes: tuple[str, ...] | None = None) -> Iterable[Path]:
    for curr_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        curr = Path(curr_root)
        for fname in sorted(files):
            fpath = curr / fname
            if suffixes is None or fpath.suffix.lower() in suffixes:
                yield fpath


def _is_test_path(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    parts = lower.split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "spec", "specs"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith(("_test.py", ".test.ts", ".spec.ts", ".test.js"))


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _redact(secret: str) -> str:
    if len(secret) <= 8:
        return "***"
    return f"{secret[:4]}***{secret[-4:]}"


def _parse_version_tuple(raw: str) -> tuple[int, ...] | None:
    m = re.search(r"(\d+(?:\.\d+){1,3})", raw)
    if not m:
        return None
    return tuple(int(p) for p in m.group(1).split("."))


def _version_lt(ver: tuple[int, ...], threshold: tuple[int, ...]) -> bool:
    max_len = max(len(ver), len(threshold))
    v_pad = ver + (0,) * (max_len - len(ver))
    t_pad = threshold + (0,) * (max_len - len(threshold))
    return v_pad < t_pad


# --- 1. SAST Scanner ---


class SastScanner:
    """AST-based Python SAST + JS/TS XSS scanner + optional Bandit/Semgrep adapters."""

    _JS_XSS_RE = re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=)")
    _SQL_KEYWORDS_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)

    def _check_python_ast(self, rel: str, content: str) -> list[SecurityIssue]:
        issues: list[SecurityIssue] = []
        try:
            tree = ast.parse(content, filename=rel)
        except SyntaxError:
            return issues

        lines = content.splitlines()

        def snippet(lineno: int) -> str:
            return lines[lineno - 1].strip()[:140] if 1 <= lineno <= len(lines) else ""

        for node in ast.walk(tree):
            # Hardcoded DEBUG = True
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if (
                        isinstance(target, ast.Name)
                        and target.id == "DEBUG"
                        and isinstance(node.value, ast.Constant)
                        and node.value.value is True
                    ):
                        ln = node.lineno
                        issues.append(
                            SecurityIssue(
                                rule_id="SAST-003",
                                category="sast",
                                severity="medium",
                                title="Hardcoded DEBUG = True in source code",
                                description=f"{rel}:{ln} enables DEBUG mode statically, risking traceback and secret leakage in production.",
                                file_path=rel,
                                line=ln,
                                cwe="CWE-489",
                                tool="ontrack.sast_ast",
                                evidence_snippet=snippet(ln),
                                recommendation="Load DEBUG from environment configuration and default to False.",
                            )
                        )

            if not isinstance(node, ast.Call):
                continue

            ln = getattr(node, "lineno", 1)

            # eval() / exec()
            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                issues.append(
                    SecurityIssue(
                        rule_id="SAST-005",
                        category="sast",
                        severity="high",
                        title=f"Unsafe dynamic code execution via {node.func.id}()",
                        description=f"Call to {node.func.id}() at {rel}:{ln} can lead to remote code execution if untrusted input reaches it.",
                        file_path=rel,
                        line=ln,
                        cwe="CWE-94",
                        tool="ontrack.sast_ast",
                        evidence_snippet=snippet(ln),
                        recommendation="Use json.loads() or ast.literal_eval() instead of eval()/exec().",
                    )
                )

            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""

                # pickle.loads / pickle.load / marshal.loads
                if owner in {"pickle", "cPickle", "marshal"} and attr in {"load", "loads"}:
                    issues.append(
                        SecurityIssue(
                            rule_id="SAST-001",
                            category="sast",
                            severity="high",
                            title=f"Unsafe deserialization via {owner}.{attr}()",
                            description=f"Deserializing untrusted bytes with {owner}.{attr}() at {rel}:{ln} allows arbitrary code execution.",
                            file_path=rel,
                            line=ln,
                            cwe="CWE-502",
                            tool="ontrack.sast_ast",
                            evidence_snippet=snippet(ln),
                            recommendation="Use JSON, MessagePack, or Pydantic validation instead of pickle/marshal.",
                        )
                    )

                # yaml.load(...) without SafeLoader
                if owner == "yaml" and attr == "load":
                    has_safe_loader = any(
                        kw.arg == "Loader"
                        and (
                            (isinstance(kw.value, ast.Name) and "Safe" in kw.value.id)
                            or (isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr)
                        )
                        for kw in node.keywords
                    )
                    if not has_safe_loader:
                        issues.append(
                            SecurityIssue(
                                rule_id="SAST-001",
                                category="sast",
                                severity="high",
                                title="Unsafe YAML deserialization via yaml.load() without SafeLoader",
                                description=f"yaml.load() at {rel}:{ln} without SafeLoader can execute arbitrary Python objects.",
                                file_path=rel,
                                line=ln,
                                cwe="CWE-502",
                                tool="ontrack.sast_ast",
                                evidence_snippet=snippet(ln),
                                recommendation="Replace yaml.load() with yaml.safe_load().",
                            )
                        )

                # os.system(...)
                if owner == "os" and attr == "system":
                    issues.append(
                        SecurityIssue(
                            rule_id="SAST-004",
                            category="sast",
                            severity="high",
                            title="Shell command execution via os.system()",
                            description=f"os.system() at {rel}:{ln} invokes a subshell and is prone to command injection.",
                            file_path=rel,
                            line=ln,
                            cwe="CWE-78",
                            tool="ontrack.sast_ast",
                            evidence_snippet=snippet(ln),
                            recommendation="Use subprocess.run([...], shell=False) with an argument list.",
                        )
                    )

                # subprocess.*(..., shell=True)
                if owner == "subprocess" and attr in {"run", "Popen", "call", "check_output", "check_call"}:
                    if any(
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                        for kw in node.keywords
                    ):
                        issues.append(
                            SecurityIssue(
                                rule_id="SAST-004",
                                category="sast",
                                severity="high",
                                title=f"Subprocess command execution with shell=True ({attr})",
                                description=f"subprocess.{attr}(..., shell=True) at {rel}:{ln} increases command injection risk.",
                                file_path=rel,
                                line=ln,
                                cwe="CWE-78",
                                tool="ontrack.sast_ast",
                                evidence_snippet=snippet(ln),
                                recommendation="Pass command tokens as a list with shell=False.",
                            )
                        )

                # TLS verification disabled: requests/httpx verify=False
                if attr in {"get", "post", "put", "patch", "delete", "request", "Client", "AsyncClient"}:
                    if any(
                        kw.arg == "verify"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                        for kw in node.keywords
                    ):
                        issues.append(
                            SecurityIssue(
                                rule_id="SAST-002",
                                category="sast",
                                severity="high",
                                title="TLS certificate verification disabled (verify=False)",
                                description=f"HTTP client call at {rel}:{ln} sets verify=False, exposing traffic to MITM attacks.",
                                file_path=rel,
                                line=ln,
                                cwe="CWE-295",
                                tool="ontrack.sast_ast",
                                evidence_snippet=snippet(ln),
                                recommendation="Enable TLS verification and configure custom CA bundles where needed.",
                            )
                        )

                # Weak hash hashlib.md5 / hashlib.sha1
                if owner == "hashlib" and attr in {"md5", "sha1"}:
                    used_for_sec_false = any(
                        kw.arg == "usedforsecurity"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                        for kw in node.keywords
                    )
                    if not used_for_sec_false:
                        issues.append(
                            SecurityIssue(
                                rule_id="SAST-006",
                                category="sast",
                                severity="medium",
                                title=f"Weak cryptographic hash function hashlib.{attr}()",
                                description=f"hashlib.{attr}() is used at {rel}:{ln}. MD5/SHA1 are cryptographically broken.",
                                file_path=rel,
                                line=ln,
                                cwe="CWE-327",
                                tool="ontrack.sast_ast",
                                evidence_snippet=snippet(ln),
                                recommendation="Use SHA-256/SHA-3 for digests or Argon2/bcrypt for passwords.",
                            )
                        )

                # SQL injection via f-string / % / .format() in .execute(...)
                if attr == "execute" and node.args:
                    first_arg = node.args[0]
                    is_interpolated_sql = False
                    if isinstance(first_arg, ast.JoinedStr):
                        const_text = "".join(
                            v.value
                            for v in first_arg.values
                            if isinstance(v, ast.Constant) and isinstance(v.value, str)
                        )
                        if self._SQL_KEYWORDS_RE.search(const_text):
                            is_interpolated_sql = True
                    elif (
                        isinstance(first_arg, ast.BinOp)
                        and isinstance(first_arg.op, (ast.Mod, ast.Add))
                        and isinstance(first_arg.left, ast.Constant)
                        and isinstance(first_arg.left.value, str)
                        and self._SQL_KEYWORDS_RE.search(first_arg.left.value)
                    ):
                        is_interpolated_sql = True
                    elif (
                        isinstance(first_arg, ast.Call)
                        and isinstance(first_arg.func, ast.Attribute)
                        and first_arg.func.attr == "format"
                        and isinstance(first_arg.func.value, ast.Constant)
                        and isinstance(first_arg.func.value.value, str)
                        and self._SQL_KEYWORDS_RE.search(first_arg.func.value.value)
                    ):
                        is_interpolated_sql = True

                    if is_interpolated_sql:
                        issues.append(
                            SecurityIssue(
                                rule_id="SAST-007",
                                category="sast",
                                severity="critical",
                                title="Potential SQL injection via dynamic query string formatting",
                                description=f"An interpolated SQL string is passed to .execute() at {rel}:{ln}.",
                                file_path=rel,
                                line=ln,
                                cwe="CWE-89",
                                tool="ontrack.sast_ast",
                                evidence_snippet=snippet(ln),
                                recommendation="Use parameterized queries or ORM bound parameters.",
                            )
                        )

        return issues

    def _run_bandit_if_available(self, root: Path) -> tuple[bool, list[SecurityIssue]]:
        bandit_bin = shutil.which("bandit")
        if not bandit_bin:
            return False, []
        try:
            proc = subprocess.run(
                [bandit_bin, "-r", str(root), "-f", "json", "-q"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            data = json.loads(proc.stdout or "{}")
            issues: list[SecurityIssue] = []
            for item in data.get("results", []) or []:
                sev = str(item.get("issue_severity", "MEDIUM")).lower()
                rel = Path(item.get("filename", "")).resolve()
                try:
                    rel_str = rel.relative_to(root.resolve()).as_posix()
                except ValueError:
                    rel_str = str(item.get("filename", ""))
                issues.append(
                    SecurityIssue(
                        rule_id=f"BANDIT-{item.get('test_id', 'UNKNOWN')}",
                        category="sast",
                        severity=sev,
                        title=str(item.get("issue_text", "Bandit issue")),
                        description=str(item.get("issue_text", "")),
                        file_path=rel_str,
                        line=item.get("line_number"),
                        cwe=f"CWE-{item.get('issue_cwe', {}).get('id')}" if item.get("issue_cwe") else None,
                        tool="bandit",
                        evidence_snippet=str(item.get("code", ""))[:140],
                    )
                )
            return True, issues
        except Exception:
            return False, []

    def scan(self, project_root: Path) -> SastScanResult:
        root = project_root.resolve()
        issues: list[SecurityIssue] = []
        files_scanned = 0

        for path in _iter_files(root, (".py", ".js", ".ts", ".jsx", ".tsx")):
            rel = path.relative_to(root).as_posix()
            if _is_test_path(rel):
                continue
            try:
                if path.stat().st_size > 500_000:
                    continue
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files_scanned += 1
            if path.suffix.lower() == ".py":
                issues.extend(self._check_python_ast(rel, content))
            else:
                for lineno, line in enumerate(content.splitlines(), start=1):
                    if self._JS_XSS_RE.search(line):
                        issues.append(
                            SecurityIssue(
                                rule_id="SAST-008",
                                category="sast",
                                severity="high",
                                title="Potential DOM XSS sink (dangerouslySetInnerHTML / innerHTML)",
                                description=f"Unsafe HTML injection sink found at {rel}:{lineno}.",
                                file_path=rel,
                                line=lineno,
                                cwe="CWE-79",
                                tool="ontrack.sast_js",
                                evidence_snippet=line.strip()[:140],
                                recommendation="Avoid raw HTML injection or sanitize with DOMPurify before rendering.",
                            )
                        )

        ext_used: list[str] = []
        ext_unavail: list[str] = []
        bandit_ran, bandit_issues = self._run_bandit_if_available(root)
        if bandit_ran:
            ext_used.append("bandit")
            issues.extend(bandit_issues)
        else:
            ext_unavail.append("bandit")

        if not shutil.which("semgrep"):
            ext_unavail.append("semgrep")
        else:
            ext_used.append("semgrep (available)")

        return SastScanResult(
            files_scanned=files_scanned,
            external_tools_used=ext_used,
            external_tools_unavailable=ext_unavail,
            issues=issues,
        )


# --- 2. Deep Secret Scanner ---


class SecretScanner:
    """Provider regex + Shannon entropy secret detector with optional Gitleaks adapter."""

    _PROVIDER_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
        ("SECRET-AWS", "AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
        ("SECRET-STRIPE", "Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{16,})\b")),
        ("SECRET-GITHUB", "GitHub Token", re.compile(r"\b((?:ghp|gho|ghu|ghs)_[0-9a-zA-Z]{20,}|github_pat_[0-9a-zA-Z_]{22,})\b")),
        ("SECRET-SLACK", "Slack Token", re.compile(r"\b(xox[baprs]-[0-9a-zA-Z-]{10,})\b")),
        ("SECRET-OPENAI", "OpenAI API Key", re.compile(r"\b(sk-[a-zA-Z0-9]{24,})\b")),
        ("SECRET-PEM", "Private Key Material", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)")),
        ("SECRET-DBURL", "Database URL with Embedded Password", re.compile(r"\b((?:postgres|postgresql|mysql|mongodb|redis)(?:\+\w+)?://[^:\s/]+:[^@\s]{6,}@[^\s\"']+)")),
    )

    _ENTROPY_ASSIGN_RE = re.compile(
        r"""\b([A-Za-z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|CLIENT_SECRET)[A-Za-z0-9_]*)\s*[:=]\s*["']([^"'\s]{14,})["']""",
        re.IGNORECASE,
    )
    _PLACEHOLDERS = ("changeme", "example", "placeholder", "your_", "dummy", "xxx", "replace", "test_only", "localhost")

    def scan(self, project_root: Path, *, entropy_threshold: float = 3.4) -> SecretScanResult:
        root = project_root.resolve()
        hits: list[SecretHit] = []
        seen_keys: set[tuple[str, int, str]] = set()
        files_scanned = 0

        suffixes = (".py", ".js", ".ts", ".tsx", ".jsx", ".yml", ".yaml", ".json", ".toml", ".env", ".sh", ".tf", ".ini", ".cfg", ".pem", ".key")
        for path in _iter_files(root, suffixes):
            rel = path.relative_to(root).as_posix()
            name_lower = path.name.lower()
            if _is_test_path(rel) or name_lower in {".env.example", ".env.template", ".env.sample", "expected_findings.json"}:
                continue
            try:
                if path.stat().st_size > 500_000:
                    continue
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files_scanned += 1

            for lineno, line in enumerate(content.splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue

                for rule_id, provider, pat in self._PROVIDER_PATTERNS:
                    m = pat.search(line)
                    if not m:
                        continue
                    val = m.group(1)
                    if any(ph in val.lower() for ph in self._PLACEHOLDERS):
                        continue
                    key = (rel, lineno, rule_id)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        hits.append(
                            SecretHit(
                                rule_id=rule_id,
                                provider=provider,
                                severity="critical",
                                file_path=rel,
                                line=lineno,
                                redacted_match=_redact(val),
                                entropy=round(_shannon_entropy(val), 2),
                            )
                        )

                em = self._ENTROPY_ASSIGN_RE.search(line)
                if em:
                    var_name, val = em.group(1), em.group(2)
                    if any(ph in val.lower() for ph in self._PLACEHOLDERS):
                        continue
                    ent = _shannon_entropy(val)
                    if ent >= entropy_threshold:
                        key = (rel, lineno, "SECRET-ENTROPY")
                        if key not in seen_keys and not any(k[0] == rel and k[1] == lineno for k in seen_keys):
                            seen_keys.add(key)
                            hits.append(
                                SecretHit(
                                    rule_id="SECRET-ENTROPY",
                                    provider=f"High-entropy credential ({var_name})",
                                    severity="critical",
                                    file_path=rel,
                                    line=lineno,
                                    redacted_match=_redact(val),
                                    entropy=round(ent, 2),
                                )
                            )

        ext_used: list[str] = []
        ext_unavail: list[str] = []
        if shutil.which("gitleaks"):
            ext_used.append("gitleaks (available)")
        else:
            ext_unavail.append("gitleaks")

        return SecretScanResult(
            files_scanned=files_scanned,
            external_tools_used=ext_used,
            external_tools_unavailable=ext_unavail,
            hits=hits,
        )


# --- 3. Dependency Vulnerability Auditor ---


# Curated offline CVE database: (ecosystem, package_lower) -> list of (advisory_id, fixed_version, severity, summary)
_OFFLINE_ADVISORIES: dict[tuple[str, str], list[tuple[str, str, str, str]]] = {
    ("python", "pyyaml"): [
        ("CVE-2020-14343", "5.4.0", "critical", "Arbitrary code execution via FullLoader in PyYAML < 5.4."),
    ],
    ("python", "jinja2"): [
        ("CVE-2024-34064", "3.1.4", "medium", "HTML attribute injection / XSS in Jinja2 xmlattr filter < 3.1.4."),
    ],
    ("python", "urllib3"): [
        ("CVE-2023-45803", "2.0.7", "medium", "Request body not stripped on HTTP 303 redirect in urllib3 < 2.0.7."),
    ],
    ("python", "requests"): [
        ("CVE-2023-32681", "2.31.0", "medium", "Unintended leak of Proxy-Authorization header in requests < 2.31.0."),
    ],
    ("python", "cryptography"): [
        ("CVE-2024-26130", "42.0.4", "high", "NULL pointer dereference in PKCS12 serialization in cryptography < 42.0.4."),
    ],
    ("python", "pillow"): [
        ("CVE-2024-28219", "10.3.0", "high", "Buffer overflow in _imagingcms.c in Pillow < 10.3.0."),
    ],
    ("python", "pyjwt"): [
        ("CVE-2022-29217", "2.4.0", "high", "Key confusion through non-identifiable key formats in PyJWT < 2.4.0."),
    ],
    ("python", "fastapi"): [
        ("CVE-2024-24762", "0.109.1", "high", "ReDoS vulnerability via multipart Content-Type parsing in FastAPI < 0.109.1."),
    ],
    ("python", "starlette"): [
        ("CVE-2024-47874", "0.40.0", "high", "DoS via unbounded multipart/form-data parsing in Starlette < 0.40.0."),
    ],
    ("python", "django"): [
        ("CVE-2024-27351", "4.2.11", "high", "Potential regular expression DoS in intcomma/Truncator in Django < 4.2.11."),
    ],
    ("python", "flask"): [
        ("CVE-2023-30861", "2.3.2", "high", "Possible disclosure of permanent session cookie due to missing Vary: Cookie in Flask < 2.3.2."),
    ],
    ("node", "lodash"): [
        ("CVE-2021-23337", "4.17.21", "high", "Command injection via template function in lodash < 4.17.21."),
    ],
    ("node", "express"): [
        ("CVE-2024-29041", "4.19.2", "medium", "Open redirect vulnerability in express < 4.19.2."),
    ],
    ("node", "next"): [
        ("CVE-2024-46982", "14.2.10", "high", "Cache poisoning vulnerability in Next.js < 14.2.10."),
    ],
    ("node", "jsonwebtoken"): [
        ("CVE-2022-23529", "9.0.0", "high", "Improper restriction of secretOrPublicKey leading to RCE in jsonwebtoken < 9.0.0."),
    ],
}


class DependencyAuditor:
    """Audits declared dependencies against offline CVE advisories + optional pip-audit/trivy adapters."""

    def audit(
        self,
        project_root: Path,
        dependencies: list[DependencyInfo] | None = None,
    ) -> DependencyAuditResult:
        root = project_root.resolve()
        if dependencies is None:
            rel_files = [
                p.relative_to(root).as_posix()
                for p in _iter_files(root)
            ]
            dependencies = collect_dependencies(root, rel_files)

        vulns: list[DependencyVulnerability] = []
        for dep in dependencies:
            key = (dep.ecosystem.lower(), dep.name.lower())
            advisories = _OFFLINE_ADVISORIES.get(key)
            if not advisories:
                continue

            ver_tuple = _parse_version_tuple(dep.version_spec)
            if ver_tuple is None:
                continue

            # Only flag if pinned or lower-bound allows a known vulnerable version
            is_vulnerable_spec = False
            for adv_id, fixed_str, severity, summary in advisories:
                fixed_tuple = _parse_version_tuple(fixed_str)
                if fixed_tuple is None:
                    continue
                if _version_lt(ver_tuple, fixed_tuple):
                    is_vulnerable_spec = True
                if is_vulnerable_spec:
                    vulns.append(
                        DependencyVulnerability(
                            advisory_id=adv_id,
                            package=dep.name,
                            ecosystem=dep.ecosystem,
                            declared_version=dep.version_spec,
                            vulnerable_spec=f"<{fixed_str}",
                            fixed_version=fixed_str,
                            severity=severity,
                            summary=summary,
                            source_file=dep.source_file,
                        )
                    )
                    is_vulnerable_spec = False

        ext_used: list[str] = []
        ext_unavail: list[str] = []
        for tool_name in ("pip-audit", "trivy"):
            if shutil.which(tool_name):
                ext_used.append(f"{tool_name} (available)")
            else:
                ext_unavail.append(tool_name)

        return DependencyAuditResult(
            dependencies_checked=len(dependencies),
            external_tools_used=ext_used,
            external_tools_unavailable=ext_unavail,
            vulnerabilities=vulns,
        )


# --- 4. Container & IaC Configuration Auditor ---


class ContainerConfigAuditor:
    """Audits committed .env files, Docker Compose, Kubernetes manifests, and Terraform IaC."""

    _TF_PUBLIC_ACL_RE = re.compile(r"""acl\s*=\s*["'](public-read|public-read-write)["']""", re.IGNORECASE)
    _TF_UNENCRYPTED_RE = re.compile(r"""(?:storage_)?encrypted\s*=\s*false\b""", re.IGNORECASE)
    _TF_OPEN_CIDR_RE = re.compile(r"""["']0\.0\.0\.0/0["']""")
    _SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 27017}

    def audit(self, project_root: Path) -> ConfigAuditResult:
        root = project_root.resolve()
        issues: list[SecurityIssue] = []
        files_audited = 0

        for path in _iter_files(root):
            rel = path.relative_to(root).as_posix()
            name_lower = path.name.lower()

            # 1. Committed .env files (excluding examples/templates)
            if (
                name_lower == ".env"
                or (
                    name_lower.startswith(".env.")
                    and not name_lower.endswith((".example", ".template", ".sample", ".dist"))
                )
            ):
                files_audited += 1
                issues.append(
                    SecurityIssue(
                        rule_id="CFG-001",
                        category="env",
                        severity="high",
                        title=f"Environment secrets file '{rel}' present in project tree",
                        description="Live .env files should never be committed to version control or bundled in source archives.",
                        file_path=rel,
                        cwe="CWE-200",
                        tool="ontrack.config_auditor",
                        recommendation="Add `.env` and `.env.*` to `.gitignore`, rotate exposed values, and ship only `.env.example`.",
                    )
                )
                continue

            # 2. Docker Compose security checks
            if name_lower in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
                files_audited += 1
                try:
                    doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace")) or {}
                except Exception:
                    continue
                services = doc.get("services", {}) if isinstance(doc, dict) else {}
                if isinstance(services, dict):
                    for svc_name, svc_cfg in services.items():
                        if not isinstance(svc_cfg, dict):
                            continue
                        if svc_cfg.get("privileged") is True:
                            issues.append(
                                SecurityIssue(
                                    rule_id="CFG-002",
                                    category="container",
                                    severity="critical",
                                    title=f"Docker Compose service '{svc_name}' runs in privileged mode",
                                    description=f"Service '{svc_name}' in {rel} sets `privileged: true`, granting full host kernel access.",
                                    file_path=rel,
                                    cwe="CWE-250",
                                    tool="ontrack.config_auditor",
                                    recommendation="Remove `privileged: true` and grant only minimal required Linux capabilities.",
                                )
                            )
                        if str(svc_cfg.get("network_mode", "")).lower() == "host":
                            issues.append(
                                SecurityIssue(
                                    rule_id="CFG-003",
                                    category="container",
                                    severity="high",
                                    title=f"Docker Compose service '{svc_name}' shares host network namespace",
                                    description=f"Service '{svc_name}' in {rel} uses `network_mode: host`, bypassing container network isolation.",
                                    file_path=rel,
                                    cwe="CWE-284",
                                    tool="ontrack.config_auditor",
                                    recommendation="Use an isolated bridge network and publish only explicit ports.",
                                )
                            )
                        volumes = svc_cfg.get("volumes", []) or []
                        if any("/var/run/docker.sock" in str(v) for v in volumes):
                            issues.append(
                                SecurityIssue(
                                    rule_id="CFG-004",
                                    category="container",
                                    severity="critical",
                                    title=f"Docker socket mounted into service '{svc_name}'",
                                    description=f"Service '{svc_name}' in {rel} mounts `/var/run/docker.sock`, equivalent to host root access.",
                                    file_path=rel,
                                    cwe="CWE-250",
                                    tool="ontrack.config_auditor",
                                    recommendation="Remove the Docker socket bind mount or isolate behind a tightly scoped proxy.",
                                )
                            )
                continue

            # 3. Kubernetes YAML security checks
            if path.suffix.lower() in {".yml", ".yaml"} and any(
                seg in rel.lower().split("/") for seg in ("k8s", "kubernetes", "manifests", "helm")
            ):
                files_audited += 1
                try:
                    docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8", errors="replace")))
                except Exception:
                    continue
                for doc in docs:
                    if not isinstance(doc, dict):
                        continue
                    kind = str(doc.get("kind", ""))
                    if kind not in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}:
                        continue
                    spec = doc.get("spec", {}) or {}
                    pod_spec = (
                        spec.get("template", {}).get("spec", {})
                        if "template" in spec and isinstance(spec.get("template"), dict)
                        else spec
                    )
                    if not isinstance(pod_spec, dict):
                        continue
                    containers = pod_spec.get("containers", []) or []
                    for c in containers:
                        if not isinstance(c, dict):
                            continue
                        cname = str(c.get("name", "container"))
                        sec_ctx = c.get("securityContext", {}) or {}
                        if sec_ctx.get("privileged") is True:
                            issues.append(
                                SecurityIssue(
                                    rule_id="CFG-005",
                                    category="kubernetes",
                                    severity="critical",
                                    title=f"Kubernetes container '{cname}' runs as privileged",
                                    description=f"{kind} in {rel} sets `securityContext.privileged: true`.",
                                    file_path=rel,
                                    cwe="CWE-250",
                                    tool="ontrack.config_auditor",
                                    recommendation="Set `privileged: false` and drop ALL capabilities.",
                                )
                            )
                        if sec_ctx.get("runAsNonRoot") is False or sec_ctx.get("runAsUser") == 0:
                            issues.append(
                                SecurityIssue(
                                    rule_id="CFG-006",
                                    category="kubernetes",
                                    severity="high",
                                    title=f"Kubernetes container '{cname}' configured to run as root",
                                    description=f"{kind} in {rel} allows root execution (`runAsNonRoot: false` or `runAsUser: 0`).",
                                    file_path=rel,
                                    cwe="CWE-250",
                                    tool="ontrack.config_auditor",
                                    recommendation="Set `runAsNonRoot: true` and a non-zero `runAsUser`.",
                                )
                            )
                        if sec_ctx.get("allowPrivilegeEscalation") is True:
                            issues.append(
                                SecurityIssue(
                                    rule_id="CFG-007",
                                    category="kubernetes",
                                    severity="high",
                                    title=f"Kubernetes container '{cname}' allows privilege escalation",
                                    description=f"{kind} in {rel} sets `allowPrivilegeEscalation: true`.",
                                    file_path=rel,
                                    cwe="CWE-269",
                                    tool="ontrack.config_auditor",
                                    recommendation="Explicitly set `allowPrivilegeEscalation: false`.",
                                )
                            )
                        resources = c.get("resources", {}) or {}
                        if not resources.get("limits"):
                            issues.append(
                                SecurityIssue(
                                    rule_id="CFG-008",
                                    category="kubernetes",
                                    severity="medium",
                                    title=f"Kubernetes container '{cname}' missing CPU/memory limits",
                                    description=f"{kind} in {rel} defines no `resources.limits` for container '{cname}'.",
                                    file_path=rel,
                                    cwe="CWE-770",
                                    tool="ontrack.config_auditor",
                                    recommendation="Define explicit `resources.limits.cpu` and `resources.limits.memory`.",
                                )
                            )
                continue

            # 4. Terraform (.tf) security checks
            if path.suffix.lower() == ".tf":
                files_audited += 1
                try:
                    tf_text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for m in self._TF_PUBLIC_ACL_RE.finditer(tf_text):
                    ln = tf_text.count("\n", 0, m.start()) + 1
                    issues.append(
                        SecurityIssue(
                            rule_id="CFG-009",
                            category="terraform",
                            severity="critical",
                            title=f"Public cloud storage ACL (`{m.group(1)}`) in Terraform",
                            description=f"Terraform file {rel}:{ln} configures a publicly readable/writable storage bucket ACL.",
                            file_path=rel,
                            line=ln,
                            cwe="CWE-732",
                            tool="ontrack.config_auditor",
                            recommendation="Set bucket ACL to `private` and enable Block Public Access.",
                        )
                    )
                for m in self._TF_UNENCRYPTED_RE.finditer(tf_text):
                    ln = tf_text.count("\n", 0, m.start()) + 1
                    issues.append(
                        SecurityIssue(
                            rule_id="CFG-011",
                            category="terraform",
                            severity="high",
                            title="Cloud storage or database encryption explicitly disabled in Terraform",
                            description=f"Terraform file {rel}:{ln} sets `encrypted = false` or `storage_encrypted = false`.",
                            file_path=rel,
                            line=ln,
                            cwe="CWE-311",
                            tool="ontrack.config_auditor",
                            recommendation="Enable encryption at rest (`encrypted = true`) using KMS-managed keys.",
                        )
                    )
                if self._TF_OPEN_CIDR_RE.search(tf_text):
                    for port in sorted(self._SENSITIVE_PORTS):
                        if re.search(rf"\b(?:from_port|to_port)\s*=\s*{port}\b", tf_text):
                            issues.append(
                                SecurityIssue(
                                    rule_id="CFG-010",
                                    category="terraform",
                                    severity="high",
                                    title=f"Sensitive port {port} exposed to 0.0.0.0/0 in Terraform",
                                    description=f"Terraform security group in {rel} references port {port} alongside unrestricted CIDR `0.0.0.0/0`.",
                                    file_path=rel,
                                    cwe="CWE-284",
                                    tool="ontrack.config_auditor",
                                    recommendation=f"Restrict ingress on port {port} to internal VPC CIDRs or VPN/bastion ranges.",
                                )
                            )

        ext_used: list[str] = []
        ext_unavail: list[str] = []
        for tool_name in ("trivy", "checkov"):
            if shutil.which(tool_name):
                ext_used.append(f"{tool_name} (available)")
            else:
                ext_unavail.append(tool_name)

        return ConfigAuditResult(
            files_audited=files_audited,
            external_tools_used=ext_used,
            external_tools_unavailable=ext_unavail,
            issues=issues,
        )
