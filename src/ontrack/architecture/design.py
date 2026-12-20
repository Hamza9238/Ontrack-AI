"""Phase 5 System Design Consistency Analyzer: compares documented requirements vs implementation evidence."""

from __future__ import annotations

import os
from pathlib import Path
import re

from ontrack.architecture.models import (
    DesignConsistencyResult,
    DesignRequirementCheck,
)
from ontrack.discovery.scanner import IGNORED_DIRS

# (req_id, capability_name, doc_requirement_patterns, code_implementation_patterns)
_REQUIREMENT_SPECS: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "REQ-EMAIL-VERIFY",
        "Email Verification Workflow",
        (
            r"\bemail\s+verif(?:ication|y)\b",
            r"\bverify\s+(?:their\s+|user\s+)?email\b",
            r"\bconfirm(?:ation)?\s+email\b",
        ),
        (
            r"\bverify_email\b",
            r"\bemail_verified\b",
            r"\bverification_token\b",
            r"/verify-email",
            r"\bsend_verification_email\b",
        ),
    ),
    (
        "REQ-PASSWORD-RESET",
        "Password Reset / Account Recovery",
        (
            r"\bpassword\s+reset\b",
            r"\bforgot\s+password\b",
            r"\baccount\s+recovery\b",
        ),
        (
            r"\breset_password\b",
            r"\bforgot_password\b",
            r"/reset-password",
            r"/forgot-password",
            r"\bpassword_reset_token\b",
        ),
    ),
    (
        "REQ-RATE-LIMIT",
        "API Rate Limiting",
        (
            r"\brate\s+limit(?:ing|er)?\b",
            r"\bthrottl(?:ing|e)\b",
        ),
        (
            r"\bslowapi\b",
            r"\bratelimit\b",
            r"\brate_limit\b",
            r"\bRateLimiter\b",
            r"\bexpress-rate-limit\b",
            r"\b429\b",
        ),
    ),
    (
        "REQ-MFA",
        "Multi-Factor Authentication (MFA / 2FA)",
        (
            r"\bmulti[- ]factor\s+auth(?:entication)?\b",
            r"\b2fa\b",
            r"\bmfa\b",
            r"\btotp\b",
        ),
        (
            r"\bpyotp\b",
            r"\btotp\b",
            r"\bmfa_enabled\b",
            r"\bverify_otp\b",
            r"\btwo_factor\b",
        ),
    ),
    (
        "REQ-AUDIT-LOG",
        "Security / Business Audit Logging",
        (
            r"\baudit\s+log(?:ging|s)?\b",
            r"\baudit\s+trail\b",
        ),
        (
            r"\baudit_log\b",
            r"\bAuditLog\b",
            r"\brecord_audit\b",
            r"\bwrite_audit\b",
        ),
    ),
    (
        "REQ-HEALTH-CHECK",
        "Service Health Check Endpoint",
        (
            r"\bhealth\s*check\b",
            r"\b/healthz?\b",
            r"\breadiness\s+probe\b",
        ),
        (
            r"""["']/health(?:z|check)?["']""",
            r"""["']/readyz?["']""",
            r"\bHEALTHCHECK\b",
        ),
    ),
)

_DOC_SUFFIXES = (".md", ".rst", ".txt")
_CODE_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".rb")
_REQUIREMENT_CONTEXT_RE = re.compile(
    r"\b(?:must|shall|require[ds]?|support[s]?|should|needs?\s+to|feature|workflow)\b",
    re.IGNORECASE,
)


def _is_test_rel(rel: str) -> bool:
    parts = rel.lower().split("/")
    return any(seg in {"tests", "test", "__tests__", "spec", "benchmarks"} for seg in parts[:-1])


class DesignConsistencyAnalyzer:
    """Checks stated system requirements in docs against implementation evidence and builds a data-flow diagram."""

    def analyze(self, project_root: Path) -> DesignConsistencyResult:
        root = project_root.resolve()
        doc_texts: dict[str, str] = {}
        code_texts: dict[str, str] = {}
        has_api = False
        has_db = False
        has_cache = False
        has_frontend = False

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                lower = rel.lower()

                if _is_test_rel(rel):
                    continue

                if fpath.suffix.lower() in _DOC_SUFFIXES and (
                    lower.endswith(".md")
                    or "docs/" in lower
                    or fpath.name.lower().startswith(("readme", "spec", "design", "requirements", "architecture"))
                ):
                    try:
                        if fpath.stat().st_size <= 400_000:
                            doc_texts[rel] = fpath.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        pass
                elif fpath.suffix.lower() in _CODE_SUFFIXES or fpath.name.lower() == "dockerfile":
                    try:
                        if fpath.stat().st_size <= 400_000:
                            txt = fpath.read_text(encoding="utf-8", errors="replace")
                            code_texts[rel] = txt
                            if any(k in txt for k in ("FastAPI(", "APIRouter(", "Flask(", "express()")):
                                has_api = True
                            if any(k in txt for k in ("__tablename__", "sqlalchemy", "sqlite3", "psycopg", "prisma")):
                                has_db = True
                            if any(k in txt for k in ("import redis", "Redis(", "memcached")):
                                has_cache = True
                            if fpath.suffix.lower() in {".tsx", ".jsx", ".vue", ".svelte"}:
                                has_frontend = True
                    except OSError:
                        pass

        checked: list[DesignRequirementCheck] = []
        missing: list[DesignRequirementCheck] = []

        for req_id, capability, doc_pats, code_pats in _REQUIREMENT_SPECS:
            doc_hits: list[str] = []
            for doc_rel, text in sorted(doc_texts.items()):
                for line in text.splitlines():
                    if any(re.search(p, line, re.IGNORECASE) for p in doc_pats):
                        if _REQUIREMENT_CONTEXT_RE.search(line) or line.lstrip().startswith(("-", "*", "#")):
                            doc_hits.append(doc_rel)
                            break

            if not doc_hits:
                continue

            impl_hits: list[str] = []
            for code_rel, text in sorted(code_texts.items()):
                if any(re.search(p, text, re.IGNORECASE) for p in code_pats):
                    impl_hits.append(code_rel)

            is_impl = bool(impl_hits)
            rec = DesignRequirementCheck(
                requirement_id=req_id,
                capability=capability,
                documented_in=doc_hits,
                implemented=is_impl,
                implementation_evidence=impl_hits[:10],
                detail=(
                    f"Documented in {', '.join(doc_hits)} and matched implementation evidence in {', '.join(impl_hits[:3])}."
                    if is_impl
                    else f"Documented in {', '.join(doc_hits)}, but no corresponding implementation workflow was found in source code."
                ),
            )
            checked.append(rec)
            if not is_impl:
                missing.append(rec)

        # Evidence-based Mermaid data-flow diagram
        df_lines = ["flowchart LR", '    User["Client / User"]']
        if has_frontend:
            df_lines.append('    FE["Frontend UI"]')
            df_lines.append("    User --> FE")
            entry_node = "FE"
        else:
            entry_node = "User"

        if has_api:
            df_lines.append('    API["Backend API Service"]')
            df_lines.append(f"    {entry_node} --> API")
            if has_cache:
                df_lines.append('    Cache[("Cache / Redis")]')
                df_lines.append("    API --> Cache")
            if has_db:
                df_lines.append('    DB[("Database / Storage")]')
                df_lines.append("    API --> DB")
        elif has_db:
            df_lines.append('    App["Application Core"]')
            df_lines.append('    DB[("Database / Storage")]')
            df_lines.append(f"    {entry_node} --> App")
            df_lines.append("    App --> DB")
        else:
            df_lines.append('    App["Application / Library"]')
            df_lines.append(f"    {entry_node} --> App")

        return DesignConsistencyResult(
            project_name=root.name,
            docs_analyzed=sorted(doc_texts.keys()),
            requirements_checked=checked,
            missing_workflows=missing,
            mermaid_dataflow="\n".join(df_lines),
        )
