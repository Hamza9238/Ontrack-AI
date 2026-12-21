"""Phase 7 CI/CD Pipeline, Reproducibility, Git History & Branch Protection Governance Auditor (Layer 8)."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess

import httpx
import yaml

from ontrack.devops.models import (
    CicdIssue,
    DevOpsAuditResult,
    GitHubGovernanceSnapshot,
    GitRepoHygiene,
)
from ontrack.discovery.scanner import IGNORED_DIRS

_UNPINNED_ACTION_RE = re.compile(r"^[^/\s]+/[^@\s]+@(?:main|master|latest|HEAD)$", re.IGNORECASE)
_INJECTION_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body|commits\[\d+\]\.message)|head_ref)\s*\}\}",
    re.IGNORECASE,
)
_SENSITIVE_HISTORY_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.production|\.local|\.staging)?|id_rsa|id_ed25519|[^/]+\.(?:pem|key|p12|pfx))$",
    re.IGNORECASE,
)
_LOCKFILE_NAMES = frozenset(
    {
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "requirements.lock",
        "pdm.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lockb",
        "bun.lock",
        "go.sum",
        "cargo.lock",
    }
)
_MANIFEST_NAMES = frozenset(
    {"pyproject.toml", "requirements.txt", "package.json", "go.mod", "cargo.toml"}
)


class CicdGovernanceAuditor:
    """Audits CI/CD workflows, dependency reproducibility, Git history hygiene, and branch protection."""

    def audit_git_hygiene(self, project_root: Path) -> tuple[GitRepoHygiene, list[CicdIssue]]:
        root = project_root.resolve()
        is_git = (root / ".git").exists()
        has_gitignore = (root / ".gitignore").is_file()
        has_codeowners = any(
            (root / p).is_file()
            for p in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")
        )
        has_pr_template = any(
            (root / p).is_file()
            for p in (
                ".github/PULL_REQUEST_TEMPLATE.md",
                ".github/pull_request_template.md",
                "PULL_REQUEST_TEMPLATE.md",
            )
        )

        lockfiles: list[str] = []
        manifests: list[str] = []
        has_unpinned_manifest = False

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                lower = fname.lower()
                rel = (curr / fname).relative_to(root).as_posix()
                if lower in _LOCKFILE_NAMES:
                    lockfiles.append(rel)
                if lower in _MANIFEST_NAMES:
                    manifests.append(rel)
                    if lower == "requirements.txt":
                        try:
                            lines = [
                                ln.strip()
                                for ln in (curr / fname).read_text(encoding="utf-8", errors="replace").splitlines()
                                if ln.strip() and not ln.strip().startswith("#")
                            ]
                            if any("==" not in ln for ln in lines):
                                has_unpinned_manifest = True
                        except OSError:
                            pass
                    else:
                        has_unpinned_manifest = True

        sensitive_in_history: list[str] = []
        commit_count = 0
        if is_git and shutil.which("git"):
            try:
                cnt_proc = subprocess.run(
                    ["git", "rev-list", "--count", "HEAD"],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if cnt_proc.returncode == 0 and cnt_proc.stdout.strip().isdigit():
                    commit_count = int(cnt_proc.stdout.strip())

                hist_proc = subprocess.run(
                    ["git", "log", "--all", "--name-only", "--pretty=format:"],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if hist_proc.returncode == 0:
                    seen: set[str] = set()
                    for line in hist_proc.stdout.splitlines():
                        f = line.strip()
                        if not f or f in seen:
                            continue
                        seen.add(f)
                        if _SENSITIVE_HISTORY_RE.search(f):
                            sensitive_in_history.append(f)
            except Exception:
                pass

        issues: list[CicdIssue] = []

        if sensitive_in_history:
            issues.append(
                CicdIssue(
                    rule_id="CICD-008",
                    severity="critical",
                    category="git_history",
                    title=f"Sensitive credential/key file(s) found in Git commit history ({len(sensitive_in_history)})",
                    description=(
                        f"Git history contains sensitive file(s): {', '.join(sensitive_in_history[:10])}. "
                        "Even if deleted in later commits, secrets remain extractable from Git history."
                    ),
                    file_path=sensitive_in_history[0],
                    recommendation="Rotate all exposed credentials immediately and purge files from history using `git filter-repo`.",
                )
            )

        if manifests and has_unpinned_manifest and not lockfiles:
            issues.append(
                CicdIssue(
                    rule_id="CICD-006",
                    severity="medium",
                    category="reproducibility",
                    title="Missing dependency lockfile compromises build reproducibility",
                    description=(
                        f"Detected dependency manifest(s) ({', '.join(manifests[:3])}) with unpinned ranges "
                        "and no lockfile (`uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, etc.)."
                    ),
                    file_path=manifests[0],
                    recommendation="Commit a deterministic lockfile and use frozen installs (`uv sync --frozen`, `npm ci`, `pip install --require-hashes`).",
                )
            )

        if is_git and not has_gitignore:
            issues.append(
                CicdIssue(
                    rule_id="CICD-009",
                    severity="low",
                    category="git_history",
                    title="Git repository missing `.gitignore` file",
                    description="Without `.gitignore`, local `.env` files, build artifacts, and virtualenvs risk accidental commits.",
                    recommendation="Add a `.gitignore` covering `.env*`, caches, build outputs, and IDE metadata.",
                )
            )

        hygiene = GitRepoHygiene(
            is_git_repo=is_git,
            has_gitignore=has_gitignore,
            has_codeowners=has_codeowners,
            has_pr_template=has_pr_template,
            commit_count=commit_count,
            sensitive_files_in_history=sorted(sensitive_in_history),
            lockfiles_found=sorted(lockfiles),
        )
        return hygiene, issues

    def audit_workflows(self, project_root: Path) -> tuple[list[str], list[CicdIssue]]:
        root = project_root.resolve()
        wf_dir = root / ".github" / "workflows"
        workflows: list[str] = []
        issues: list[CicdIssue] = []

        if not wf_dir.is_dir():
            return workflows, issues

        for wf_path in sorted(wf_dir.iterdir()):
            if wf_path.suffix.lower() not in {".yml", ".yaml"} or not wf_path.is_file():
                continue
            rel = wf_path.relative_to(root).as_posix()
            workflows.append(rel)
            try:
                raw = wf_path.read_text(encoding="utf-8", errors="replace")
                doc = yaml.safe_load(raw) or {}
            except Exception as exc:
                issues.append(
                    CicdIssue(
                        rule_id="CICD-003",
                        severity="high",
                        category="workflow",
                        title=f"Invalid YAML syntax in GitHub Actions workflow '{rel}'",
                        description=f"Failed to parse workflow YAML: {exc}",
                        file_path=rel,
                        recommendation="Validate workflow files with `actionlint` and fix YAML syntax errors.",
                    )
                )
                continue

            if not isinstance(doc, dict):
                continue

            top_perms = doc.get("permissions")
            jobs = doc.get("jobs", {}) if isinstance(doc.get("jobs"), dict) else {}

            if top_perms == "write-all":
                issues.append(
                    CicdIssue(
                        rule_id="CICD-004",
                        severity="high",
                        category="permissions",
                        title=f"Over-privileged `permissions: write-all` in {rel}",
                        description="Granting `write-all` to GITHUB_TOKEN violates least privilege across workflow steps.",
                        file_path=rel,
                        recommendation="Set explicit minimal `permissions:` (e.g., `contents: read`).",
                    )
                )
            elif top_perms is None and not any(
                isinstance(j, dict) and "permissions" in j for j in jobs.values()
            ):
                issues.append(
                    CicdIssue(
                        rule_id="CICD-004",
                        severity="medium",
                        category="permissions",
                        title=f"Missing explicit `permissions:` block in workflow {rel}",
                        description=f"Workflow '{rel}' relies on repository default GITHUB_TOKEN permissions instead of explicit least privilege.",
                        file_path=rel,
                        recommendation="Declare top-level `permissions: { contents: read }` and elevate only specific jobs.",
                    )
                )

            for job_id, job_cfg in jobs.items():
                if not isinstance(job_cfg, dict):
                    continue
                if job_cfg.get("permissions") == "write-all":
                    issues.append(
                        CicdIssue(
                            rule_id="CICD-004",
                            severity="high",
                            category="permissions",
                            title=f"Job '{job_id}' grants `permissions: write-all` in {rel}",
                            description="Over-privileged job token permissions increase supply-chain compromise blast radius.",
                            file_path=rel,
                            recommendation="Restrict job permissions to only the scopes required.",
                        )
                    )

                is_deploy_job = any(
                    kw in str(job_id).lower() for kw in ("deploy", "release", "publish")
                )
                if is_deploy_job and not job_cfg.get("environment"):
                    issues.append(
                        CicdIssue(
                            rule_id="CICD-007",
                            severity="high",
                            category="rollback",
                            title=f"Deployment job '{job_id}' has no protected `environment:` approval gate in {rel}",
                            description=(
                                f"Job '{job_id}' in '{rel}' deploys without declaring a GitHub `environment:` "
                                "where required reviewers and deployment branch policies are enforced."
                            ),
                            file_path=rel,
                            recommendation="Configure `environment: production` with required reviewers and rollback procedures.",
                        )
                    )

                steps = job_cfg.get("steps", []) or []
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    uses = str(step.get("uses", "")).strip()
                    if uses and _UNPINNED_ACTION_RE.match(uses):
                        issues.append(
                            CicdIssue(
                                rule_id="CICD-003",
                                severity="high",
                                category="supply_chain",
                                title=f"Unpinned GitHub Action `{uses}` in {rel}",
                                description=(
                                    f"Workflow '{rel}' references mutable branch/tag `{uses}`, exposing CI/CD "
                                    "to upstream supply-chain tampering."
                                ),
                                file_path=rel,
                                recommendation="Pin third-party GitHub Actions to an immutable 40-character commit SHA.",
                            )
                        )
                    run_cmd = str(step.get("run", ""))
                    if run_cmd and _INJECTION_EXPR_RE.search(run_cmd):
                        issues.append(
                            CicdIssue(
                                rule_id="CICD-005",
                                severity="critical",
                                category="injection",
                                title=f"GitHub Actions expression injection in `run:` script of job '{job_id}' ({rel})",
                                description=(
                                    "Untrusted PR/issue metadata (`github.event.*` or `github.head_ref`) is interpolated "
                                    "directly into a shell command, enabling arbitrary command execution in CI."
                                ),
                                file_path=rel,
                                recommendation="Pass untrusted values via step `env:` variables and quote them safely (`\"$VAR\"`).",
                            )
                        )

        return workflows, issues

    def audit_github_governance(
        self,
        *,
        snapshot: GitHubGovernanceSnapshot | None = None,
        github_repo: str | None = None,
        github_token: str | None = None,
    ) -> tuple[bool, str | None, list[CicdIssue]]:
        """Verify branch protection via read-only snapshot or authorized GitHub API call."""
        effective_snap = snapshot
        if effective_snap is None and github_repo and github_token:
            try:
                headers = {
                    "Authorization": f"Bearer {github_token}",
                    "Accept": "application/vnd.github+json",
                }
                with httpx.Client(base_url="https://api.github.com", headers=headers, timeout=10.0) as client:
                    repo_resp = client.get(f"/repos/{github_repo}")
                    if repo_resp.status_code != 200:
                        return False, f"GitHub API returned HTTP {repo_resp.status_code} for {github_repo}.", []
                    default_branch = repo_resp.json().get("default_branch", "main")
                    prot_resp = client.get(f"/repos/{github_repo}/branches/{default_branch}/protection")
                    if prot_resp.status_code == 404:
                        effective_snap = GitHubGovernanceSnapshot(
                            repository=github_repo,
                            default_branch=default_branch,
                            branch_protection_enabled=False,
                            require_pull_request_reviews=False,
                            require_status_checks=False,
                        )
                    elif prot_resp.status_code == 200:
                        pdata = prot_resp.json()
                        pr_rev = pdata.get("required_pull_request_reviews") or {}
                        effective_snap = GitHubGovernanceSnapshot(
                            repository=github_repo,
                            default_branch=default_branch,
                            branch_protection_enabled=True,
                            require_pull_request_reviews=bool(pr_rev),
                            required_approving_review_count=int(pr_rev.get("required_approving_review_count", 0)),
                            require_status_checks=bool(pdata.get("required_status_checks")),
                            allow_force_pushes=bool((pdata.get("allow_force_pushes") or {}).get("enabled", False)),
                            allow_deletions=bool((pdata.get("allow_deletions") or {}).get("enabled", False)),
                        )
                    else:
                        return False, f"GitHub branch protection API returned HTTP {prot_resp.status_code}.", []
            except Exception as exc:
                return False, f"GitHub governance API lookup failed: {exc}", []

        if effective_snap is None:
            return (
                False,
                "No GitHub branch-protection snapshot or read-only GitHub token supplied; remote branch governance unverified.",
                [],
            )

        issues: list[CicdIssue] = []
        if not effective_snap.branch_protection_enabled:
            issues.append(
                CicdIssue(
                    rule_id="CICD-010",
                    severity="high",
                    category="branch_protection",
                    title=f"Branch protection disabled on `{effective_snap.default_branch}` ({effective_snap.repository})",
                    description="Direct pushes and unreviewed merges to the default branch are permitted.",
                    recommendation="Enable branch protection requiring PR reviews, passing CI status checks, and blocking force pushes.",
                )
            )
        else:
            if not effective_snap.require_pull_request_reviews or effective_snap.required_approving_review_count < 1:
                issues.append(
                    CicdIssue(
                        rule_id="CICD-010",
                        severity="high",
                        category="branch_protection",
                        title=f"Pull request reviews not required on `{effective_snap.default_branch}`",
                        description="Branch protection does not require at least 1 approving review before merging.",
                        recommendation="Require at least 1 approving PR review and CODEOWNERS sign-off on protected branches.",
                    )
                )
            if not effective_snap.require_status_checks:
                issues.append(
                    CicdIssue(
                        rule_id="CICD-010",
                        severity="high",
                        category="branch_protection",
                        title=f"Required CI status checks disabled on `{effective_snap.default_branch}`",
                        description="PRs can be merged even if automated test or security checks fail.",
                        recommendation="Require passing CI test & security checks before merging.",
                    )
                )
            if effective_snap.allow_force_pushes:
                issues.append(
                    CicdIssue(
                        rule_id="CICD-010",
                        severity="high",
                        category="branch_protection",
                        title=f"Force pushes allowed on `{effective_snap.default_branch}`",
                        description="Allowing force pushes on the default branch risks history tampering and lost releases.",
                        recommendation="Disable force pushes and branch deletions on protected branches.",
                    )
                )

        return True, None, issues

    def audit(
        self,
        project_root: Path,
        *,
        github_snapshot: GitHubGovernanceSnapshot | None = None,
        github_repo: str | None = None,
        github_token: str | None = None,
    ) -> DevOpsAuditResult:
        root = project_root.resolve()
        hygiene, git_issues = self.audit_git_hygiene(root)
        workflows, wf_issues = self.audit_workflows(root)
        ext_ok, ext_skip, gov_issues = self.audit_github_governance(
            snapshot=github_snapshot,
            github_repo=github_repo,
            github_token=github_token,
        )

        ext_avail = [t for t in ("actionlint", "gitleaks", "git") if shutil.which(t)]
        ext_unavail = [t for t in ("actionlint", "gitleaks", "git") if t not in ext_avail]

        return DevOpsAuditResult(
            project_name=root.name,
            workflows_audited=workflows,
            git_hygiene=hygiene,
            external_governance_verified=ext_ok,
            external_skip_reason=ext_skip,
            external_tools_available=ext_avail,
            external_tools_unavailable=ext_unavail,
            issues=wf_issues + git_issues + gov_issues,
        )
