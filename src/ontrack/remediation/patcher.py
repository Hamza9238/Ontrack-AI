"""Phase 10 Patch Generator: synthesizes clean unified-diff patches for confirmed engineering findings."""

from __future__ import annotations

import difflib
import hashlib
from pathlib import Path
import re

import yaml

from ontrack.domain.models import Finding
from ontrack.remediation.models import FileEditOp, GeneratedPatch


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_edit(rel_path: str, original: str, patched: str) -> FileEditOp | None:
    if patched == original:
        return None
    diff_lines = list(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            patched.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )
    )
    return FileEditOp(
        file_path=rel_path,
        original_content=original,
        patched_content=patched,
        before_sha256=_sha256(original),
        after_sha256=_sha256(patched),
        unified_diff="".join(diff_lines),
    )


def _ensure_python_import(content: str, import_stmt: str) -> str:
    """Insert a top-level Python import cleanly after any module docstring / __future__ import."""
    if re.search(rf"^\s*{re.escape(import_stmt)}\b", content, re.MULTILINE):
        return content

    lines = content.splitlines(keepends=True)
    insert_at = 0
    # Skip leading shebang, encoding comments, blank lines, and module docstring
    idx = 0
    while idx < len(lines) and (lines[idx].strip() == "" or lines[idx].lstrip().startswith("#")):
        idx += 1
    if idx < len(lines) and lines[idx].lstrip().startswith(('"""', "'''")):
        quote = '"""' if lines[idx].lstrip().startswith('"""') else "'''"
        stripped = lines[idx].lstrip()
        if stripped.count(quote) >= 2 and len(stripped) > 3:
            idx += 1
        else:
            idx += 1
            while idx < len(lines) and quote not in lines[idx]:
                idx += 1
            idx += 1
    while idx < len(lines) and (
        lines[idx].strip() == "" or lines[idx].lstrip().startswith("from __future__ import")
    ):
        idx += 1
    insert_at = idx
    lines.insert(insert_at, f"{import_stmt}\n")
    return "".join(lines)


class PatchGenerator:
    """Synthesizes deterministic, syntax-safe unified-diff patches for confirmed findings."""

    SUPPORTED_RULES: frozenset[str] = frozenset(
        {
            "SEC-004",
            "SEC-005",
            "SAST-001",
            "SAST-002",
            "SAST-007",
            "SECRET-ENTROPY",
            "AUTH-001",
            "AUTH-002",
            "API-001",
            "INFRA-001",
            "INFRA-002",
            "INFRA-003",
            "INFRA-004",
            "CICD-002",
            "OBS-001",
            "DB-003",
            "CACHE-001",
        }
    )

    def _primary_file(self, finding: Finding) -> str | None:
        for loc in finding.affected_locations:
            if loc.file_path:
                return loc.file_path.replace("\\", "/")
        return None

    def _patch_hardcoded_secret(self, content: str, finding: Finding) -> tuple[str, str]:
        pattern = re.compile(
            r"""^(\s*)([A-Z][A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD)[A-Z0-9_]*)\s*=\s*["'][^"'\s]{10,}["'](.*)$""",
            re.MULTILINE,
        )
        replaced = False

        def repl(m: re.Match[str]) -> str:
            nonlocal replaced
            replaced = True
            indent, var_name, tail = m.group(1), m.group(2), m.group(3)
            return f'{indent}{var_name} = os.environ.get("{var_name}", ""){tail}'

        new_text = pattern.sub(repl, content, count=1)
        if replaced:
            new_text = _ensure_python_import(new_text, "import os")
        return new_text, "Replaced hardcoded secret literal with `os.environ.get(...)`."

    def _patch_sql_injection(self, content: str, finding: Finding) -> tuple[str, str]:
        # Convert execute(f"SELECT ... '{var}'") into parameterized execute("SELECT ... :var", {"var": var})
        pattern = re.compile(
            r"""(\.execute\(\s*)f(["'])((?:(?!\2).)*?)'?\{([A-Za-z_][A-Za-z0-9_]*)\}'?((?:(?!\2).)*?)\2(\s*\))"""
        )

        def repl(m: re.Match[str]) -> str:
            prefix, quote, before, var_name, after, suffix = m.groups()
            return f'{prefix}{quote}{before}:{var_name}{after}{quote}, {{"{var_name}": {var_name}}}{suffix}'

        new_text = pattern.sub(repl, content, count=1)
        return new_text, "Converted interpolated f-string SQL query into parameterized bind query."

    def _patch_weak_password_hash(self, content: str, finding: Finding) -> tuple[str, str]:
        pattern = re.compile(
            r"""hashlib\.(?:md5|sha1)\(((?:[^()]+|\([^()]*\))+)\)\.hexdigest\(\)"""
        )

        def repl(m: re.Match[str]) -> str:
            inner = m.group(1).strip()
            return f'hashlib.pbkdf2_hmac("sha256", {inner}, b"ontrack-app-salt", 200_000).hex()'

        new_text = pattern.sub(repl, content, count=1)
        return new_text, "Upgraded weak MD5/SHA1 password hash to PBKDF2-HMAC-SHA256 (200,000 iterations)."

    def _patch_jwt_noverify(self, content: str, finding: Finding) -> tuple[str, str]:
        pattern = re.compile(
            r"""jwt\.decode\(\s*([^,\n]+)\s*,\s*options\s*=\s*\{\s*["']verify_signature["']\s*:\s*False\s*\}\s*\)"""
        )
        new_text = pattern.sub(
            r'jwt.decode(\1, os.environ.get("JWT_SECRET", ""), algorithms=["HS256"])',
            content,
            count=1,
        )
        if new_text != content:
            new_text = _ensure_python_import(new_text, "import os")
        return new_text, "Enabled cryptographic JWT signature verification with pinned HS256 algorithm."

    def _patch_wildcard_cors(self, content: str, finding: Finding) -> tuple[str, str]:
        pattern = re.compile(r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\]""")
        new_text = pattern.sub(
            'allow_origins=["https://app.example.com"]',
            content,
            count=1,
        )
        return new_text, "Restricted wildcard CORS `allow_origins=['*']` to an explicit origin allowlist."

    def _patch_dockerfile_root(self, content: str, finding: Finding) -> tuple[str, str]:
        lines = content.splitlines(keepends=True)
        if any(ln.strip().upper().startswith("USER ") and "root" not in ln.lower() for ln in lines):
            return content, "Dockerfile already uses a non-root user."
        insert_idx = len(lines)
        for i, ln in enumerate(lines):
            if ln.strip().upper().startswith(("CMD ", "ENTRYPOINT ")):
                insert_idx = i
                break
        lines.insert(
            insert_idx,
            "RUN useradd --create-home --shell /bin/sh appuser\nUSER appuser\n",
        )
        return "".join(lines), "Added dedicated non-root `USER appuser` instruction to Dockerfile."

    def _patch_dockerfile_healthcheck(self, content: str, finding: Finding) -> tuple[str, str]:
        lines = content.splitlines(keepends=True)
        if any(ln.strip().upper().startswith("HEALTHCHECK ") for ln in lines):
            return content, "Dockerfile already defines a HEALTHCHECK."
        insert_idx = len(lines)
        for i, ln in enumerate(lines):
            if ln.strip().upper().startswith(("CMD ", "ENTRYPOINT ")):
                insert_idx = i
                break
        lines.insert(
            insert_idx,
            'HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen(\'http://127.0.0.1:8000/health\')" || exit 1\n',
        )
        return "".join(lines), "Added container HEALTHCHECK probing `/health`."

    def _patch_dockerfile_latest_tag(self, content: str, finding: Finding) -> tuple[str, str]:
        lines = content.splitlines(keepends=True)
        changed = False
        out: list[str] = []
        for ln in lines:
            stripped = ln.strip()
            if stripped.upper().startswith("FROM "):
                if ":latest" in stripped:
                    if "python:latest" in stripped.lower():
                        ln = re.sub(r"python:latest", "python:3.13-slim", ln, flags=re.IGNORECASE)
                    else:
                        ln = ln.replace(":latest", ":stable")
                    changed = True
                else:
                    parts = stripped.split()
                    if len(parts) >= 2 and ":" not in parts[1] and not parts[1].startswith("--"):
                        ln = ln.replace(parts[1], f"{parts[1]}:3.13-slim" if parts[1].lower() == "python" else f"{parts[1]}:stable", 1)
                        changed = True
            out.append(ln)
        return ("".join(out) if changed else content), "Pinned unpinned/`:latest` Dockerfile base image to an explicit version tag."

    def _patch_compose_resource_limits(self, content: str, finding: Finding) -> tuple[str, str]:
        try:
            doc = yaml.safe_load(content)
        except Exception:
            return content, "Unable to parse docker-compose YAML."
        if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
            return content, "No services block found."

        changed = False
        for svc_cfg in doc["services"].values():
            if not isinstance(svc_cfg, dict):
                continue
            deploy = svc_cfg.get("deploy")
            has_limits = bool(
                (isinstance(deploy, dict) and isinstance(deploy.get("resources"), dict) and deploy["resources"].get("limits"))
                or svc_cfg.get("mem_limit")
                or svc_cfg.get("cpus")
            )
            if not has_limits:
                svc_cfg.setdefault("deploy", {})
                if isinstance(svc_cfg["deploy"], dict):
                    svc_cfg["deploy"].setdefault("resources", {})
                    svc_cfg["deploy"]["resources"]["limits"] = {
                        "cpus": "0.50",
                        "memory": "512M",
                    }
                    changed = True
        if not changed:
            return content, "Compose services already specify resource limits."
        return yaml.safe_dump(doc, sort_keys=False), "Added CPU (`0.50`) and memory (`512M`) resource limits to Compose services."

    def _patch_cicd_deploy_gate(self, content: str, finding: Finding) -> tuple[str, str]:
        try:
            doc = yaml.safe_load(content)
        except Exception:
            return content, "Unable to parse workflow YAML."
        if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
            return content, "No jobs block in workflow."

        jobs = doc["jobs"]
        if "test" not in jobs:
            new_jobs = {
                "test": {
                    "runs-on": "ubuntu-latest",
                    "steps": [
                        {"uses": "actions/checkout@v4"},
                        {"name": "Run automated test suite", "run": "pytest -q"},
                    ],
                }
            }
            new_jobs.update(jobs)
            doc["jobs"] = new_jobs
            jobs = doc["jobs"]

        changed = False
        for job_id, job_cfg in jobs.items():
            if not isinstance(job_cfg, dict):
                continue
            if any(kw in str(job_id).lower() for kw in ("deploy", "release", "publish")):
                needs = job_cfg.get("needs")
                if not needs:
                    job_cfg["needs"] = ["test"]
                    changed = True
                elif isinstance(needs, str) and needs != "test":
                    job_cfg["needs"] = [needs, "test"]
                    changed = True
                elif isinstance(needs, list) and "test" not in needs:
                    job_cfg["needs"] = [*needs, "test"]
                    changed = True
        if not changed:
            return content, "Deployment jobs are already gated on tests."
        return yaml.safe_dump(doc, sort_keys=False), "Added mandatory `test` job (`pytest`) and `needs: [test]` gate before deployment."

    def _patch_swallowed_exception(self, content: str, finding: Finding) -> tuple[str, str]:
        pattern = re.compile(
            r"""^(\s*except[^\n:]*:\n)(?:\s*#[^\n]*\n)*(\s+)pass\b""",
            re.MULTILINE,
        )
        new_text = pattern.sub(
            r'\1\2logging.getLogger(__name__).exception("Suppressed exception caught")',
            content,
            count=1,
        )
        if new_text != content:
            new_text = _ensure_python_import(new_text, "import logging")
        return new_text, "Replaced silent `except: pass` block with `logging.getLogger(__name__).exception(...)`."

    def _patch_missing_db_index(self, content: str, finding: Finding) -> tuple[str, str]:
        # Match column name from finding title `'table.col'`
        m = re.search(r"'[A-Za-z0-9_]+\.([A-Za-z0-9_]+)'", finding.title)
        if not m:
            return content, "Could not determine target column name."
        col_name = m.group(1)

        # Case 1: `col: Mapped[str]` with no mapped_column(...)
        pat_bare = re.compile(rf"""^(\s*{re.escape(col_name)}\s*:\s*Mapped\[[^\]]+\])\s*$""", re.MULTILINE)
        new_text = pat_bare.sub(r"\1 = mapped_column(index=True)", content, count=1)
        if new_text != content:
            return new_text, f"Added `mapped_column(index=True)` to column `{col_name}`."

        # Case 2: `col = mapped_column(...)` or `Column(...)` without index=True
        pat_call = re.compile(
            rf"""^(\s*{re.escape(col_name)}[^\n=]*=\s*(?:mapped_column|Column)\()([^)\n]*)(\))""",
            re.MULTILINE,
        )

        def repl(cm: re.Match[str]) -> str:
            args = cm.group(2).strip()
            if "index=" in args:
                return cm.group(0)
            sep = ", " if args else ""
            return f"{cm.group(1)}{args}{sep}index=True{cm.group(3)}"

        new_text = pat_call.sub(repl, content, count=1)
        return new_text, f"Added `index=True` to database column `{col_name}`."

    def _patch_unsafe_yaml_load(self, content: str, finding: Finding) -> tuple[str, str]:
        new_text = re.sub(r"\byaml\.load\(", "yaml.safe_load(", content, count=1)
        return new_text, "Replaced unsafe `yaml.load(...)` with `yaml.safe_load(...)`."

    def _patch_tls_verify_false(self, content: str, finding: Finding) -> tuple[str, str]:
        new_text = re.sub(r"\bverify\s*=\s*False\b", "verify=True", content, count=1)
        return new_text, "Re-enabled TLS certificate verification (`verify=True`)."

    def _patch_cache_missing_ttl(self, content: str, finding: Finding) -> tuple[str, str]:
        pat = re.compile(r"""(\b[A-Za-z0-9_.]*(?:redis|cache)[A-Za-z0-9_.]*\.set\()([^)\n]+)(\))""")

        def repl(m: re.Match[str]) -> str:
            if any(k in m.group(2) for k in ("ex=", "px=", "ttl=", "timeout=")):
                return m.group(0)
            return f"{m.group(1)}{m.group(2)}, ex=300{m.group(3)}"

        new_text = pat.sub(repl, content, count=1)
        return new_text, "Added bounded `ex=300` expiration TTL to cache write."

    def generate_for_finding(
        self,
        project_root: Path,
        finding: Finding,
        patch_id: str,
    ) -> GeneratedPatch | None:
        """Synthesize a unified-diff patch for a single finding against the current file on disk."""
        if finding.rule_id not in self.SUPPORTED_RULES:
            return None

        rel_file = self._primary_file(finding)
        if not rel_file:
            return None
        abs_path = (project_root / rel_file).resolve()
        if not abs_path.is_file():
            return None
        try:
            original = abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

        handlers = {
            "SEC-004": self._patch_hardcoded_secret,
            "SECRET-ENTROPY": self._patch_hardcoded_secret,
            "SEC-005": self._patch_sql_injection,
            "SAST-007": self._patch_sql_injection,
            "AUTH-001": self._patch_weak_password_hash,
            "AUTH-002": self._patch_jwt_noverify,
            "API-001": self._patch_wildcard_cors,
            "INFRA-001": self._patch_dockerfile_root,
            "INFRA-002": self._patch_dockerfile_healthcheck,
            "INFRA-003": self._patch_dockerfile_latest_tag,
            "INFRA-004": self._patch_compose_resource_limits,
            "CICD-002": self._patch_cicd_deploy_gate,
            "OBS-001": self._patch_swallowed_exception,
            "DB-003": self._patch_missing_db_index,
            "SAST-001": self._patch_unsafe_yaml_load,
            "SAST-002": self._patch_tls_verify_false,
            "CACHE-001": self._patch_cache_missing_ttl,
        }
        handler = handlers.get(finding.rule_id)
        if handler is None:
            return None

        patched, summary = handler(original, finding)
        edit = _make_edit(rel_file, original, patched)
        if edit is None:
            return None

        return GeneratedPatch(
            patch_id=patch_id,
            finding_id=finding.finding_id,
            rule_id=finding.rule_id,
            layer=finding.layer,
            severity=finding.severity,
            title=f"Auto-patch {finding.rule_id}: {finding.title}",
            summary=summary,
            edits=[edit],
        )

    def generate_patches(
        self,
        project_root: Path,
        findings: list[Finding],
    ) -> list[GeneratedPatch]:
        """Generate preview patches for all auto-remediable findings."""
        patches: list[GeneratedPatch] = []
        seq = 0
        for finding in findings:
            seq_candidate = f"PAT-{seq + 1:04d}"
            patch = self.generate_for_finding(project_root, finding, seq_candidate)
            if patch is not None:
                seq += 1
                patches.append(patch)
        return patches
