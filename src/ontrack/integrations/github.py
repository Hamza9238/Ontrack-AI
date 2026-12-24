"""Phase 12 GitHub Integration: HMAC-SHA256 webhooks, read-only governance fetch, PR comments, and Commit Statuses."""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any

import httpx

from ontrack.devops.models import GitHubGovernanceSnapshot
from ontrack.domain.models import ReadinessVerdict, Severity, UnifiedAssessmentReport
from ontrack.integrations.models import GitHubPublishResult, GitHubWebhookEvent


def verify_github_signature(
    payload_body: bytes,
    signature_header: str | None,
    webhook_secret: str,
) -> bool:
    """Verify GitHub `X-Hub-Signature-256` header using constant-time HMAC-SHA256 comparison."""
    if not signature_header or not webhook_secret:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        webhook_secret.encode("utf-8"),
        payload_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def parse_github_webhook(
    event_type: str,
    payload: dict[str, Any],
    delivery_id: str = "",
) -> GitHubWebhookEvent:
    """Parse GitHub push, pull_request, workflow_dispatch, or ping webhook payloads."""
    repo = payload.get("repository") or {}
    repo_full_name = str(repo.get("full_name") or "")
    default_branch = str(repo.get("default_branch") or "main")
    clone_url = str(repo.get("clone_url") or repo.get("html_url") or "")
    sender = str((payload.get("sender") or {}).get("login") or "")

    branch = ""
    commit_sha = ""
    pr_number: int | None = None
    action = str(payload.get("action") or "")

    if event_type == "push":
        ref = str(payload.get("ref") or "")
        branch = ref.removeprefix("refs/heads/")
        commit_sha = str(payload.get("after") or "")
    elif event_type == "pull_request":
        pr = payload.get("pull_request") or {}
        pr_number = int(pr["number"]) if pr.get("number") is not None else None
        head = pr.get("head") or {}
        branch = str(head.get("ref") or "")
        commit_sha = str(head.get("sha") or "")
    elif event_type == "workflow_dispatch":
        ref = str(payload.get("ref") or "")
        branch = ref.removeprefix("refs/heads/")

    return GitHubWebhookEvent(
        event_type=event_type,
        delivery_id=delivery_id,
        repository=repo_full_name,
        default_branch=default_branch,
        branch=branch,
        commit_sha=commit_sha,
        pr_number=pr_number,
        action=action,
        sender=sender,
        clone_url=clone_url,
    )


def format_pr_comment(
    report: UnifiedAssessmentReport,
    *,
    dashboard_url: str | None = None,
) -> str:
    """Render an evidence-backed 14-layer Pull Request Markdown review comment."""
    rd = report.release_decision
    by_sev = report.findings_by_severity()
    lines = [
        "<!-- ontrack-ai-report -->",
        f"## OnTrack AI™ 14-Layer Engineering Audit — `{rd.verdict.value}`",
        "",
        f"**Project:** `{report.project.project_name}` | **Report ID:** `{report.report_id}`",
        f"**Release Decision:** **{rd.verdict.value}** — {rd.summary}",
        "",
        f"**Findings:** {len(by_sev[Severity.CRITICAL])} Critical · "
        f"{len(by_sev[Severity.HIGH])} High · "
        f"{len(by_sev[Severity.MEDIUM])} Medium · "
        f"{len(by_sev[Severity.LOW])} Low",
        "",
        "| # | Engineering Layer | Status | Findings | Verified Modes |",
        "|---:|---|---|---:|---|",
    ]
    for la in report.layer_assessments:
        v_modes = ", ".join(m.value for m in la.verified_modes) or "none"
        lines.append(
            f"| {la.order} | {la.display_name} | `{la.status.value}` | {len(la.finding_ids)} | {v_modes} |"
        )

    if rd.blocking_reasons:
        lines.extend(["", "### Release Blockers"])
        for reason in rd.blocking_reasons[:10]:
            lines.append(f"- {reason}")

    if rd.verification_gaps:
        lines.extend(["", "### Verification Gaps (Honest Unverified Scopes)"])
        for gap in rd.verification_gaps[:8]:
            lines.append(f"- {gap}")

    if dashboard_url:
        lines.extend(["", f"[Open Full Interactive Evidence Report]({dashboard_url})"])

    lines.append("")
    return "\n".join(lines)


class GitHubIntegrationClient:
    """GitHub REST API v3 client for read-only governance checks, commit statuses, and PR review comments."""

    def __init__(
        self,
        *,
        token: str | None = None,
        api_base: str = "https://api.github.com",
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._token = token or os.environ.get("GITHUB_TOKEN", "")
        self._api_base = api_base.rstrip("/")
        self._external_client = http_client
        self._timeout = timeout_seconds

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "OnTrack-AI-Platform/1.0",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._external_client is not None:
            return self._external_client, False
        return httpx.Client(timeout=self._timeout), True

    def fetch_governance_snapshot(
        self,
        owner_repo: str,
        *,
        branch: str | None = None,
    ) -> GitHubGovernanceSnapshot:
        """Read-only fetch of repository default branch protection & approval rules."""
        client, owns = self._get_client()
        try:
            repo_res = client.get(f"{self._api_base}/repos/{owner_repo}", headers=self._headers())
            repo_res.raise_for_status()
            repo_data = repo_res.json()
            default_branch = branch or str(repo_data.get("default_branch") or "main")

            prot_res = client.get(
                f"{self._api_base}/repos/{owner_repo}/branches/{default_branch}/protection",
                headers=self._headers(),
            )
            if prot_res.status_code == 404:
                return GitHubGovernanceSnapshot(
                    repository=owner_repo,
                    default_branch=default_branch,
                    branch_protection_enabled=False,
                    require_pull_request_reviews=False,
                    required_approving_review_count=0,
                    require_status_checks=False,
                    allow_force_pushes=True,
                    allow_deletions=True,
                    production_environment_requires_approval=False,
                )
            prot_res.raise_for_status()
            prot = prot_res.json()
            reviews = prot.get("required_pull_request_reviews") or {}
            checks = prot.get("required_status_checks")
            force = (prot.get("allow_force_pushes") or {}).get("enabled", False)
            deletions = (prot.get("allow_deletions") or {}).get("enabled", False)

            # Check optional production environment protection rules (read-only)
            prod_requires_approval = False
            env_res = client.get(
                f"{self._api_base}/repos/{owner_repo}/environments/production",
                headers=self._headers(),
            )
            if env_res.status_code == 200:
                rules = env_res.json().get("protection_rules") or []
                prod_requires_approval = any(
                    r.get("type") == "required_reviewers" for r in rules if isinstance(r, dict)
                )

            return GitHubGovernanceSnapshot(
                repository=owner_repo,
                default_branch=default_branch,
                branch_protection_enabled=True,
                require_pull_request_reviews=bool(reviews),
                required_approving_review_count=int(reviews.get("required_approving_review_count", 0) or 0),
                require_status_checks=bool(checks),
                allow_force_pushes=bool(force),
                allow_deletions=bool(deletions),
                production_environment_requires_approval=prod_requires_approval,
            )
        finally:
            if owns:
                client.close()

    def publish_commit_status(
        self,
        owner_repo: str,
        commit_sha: str,
        report: UnifiedAssessmentReport,
        *,
        context: str = "OnTrack AI / 14-Layer Readiness",
        target_url: str | None = None,
    ) -> GitHubPublishResult:
        """Publish an honest GitHub Commit Status derived from the structured ReleaseDecision."""
        verdict = report.release_decision.verdict
        state_map = {
            ReadinessVerdict.READY: "success",
            ReadinessVerdict.CONDITIONAL: "success",
            ReadinessVerdict.NEEDS_VERIFICATION: "pending",
            ReadinessVerdict.BLOCKED: "failure",
        }
        gh_state = state_map[verdict]
        description = f"{verdict.value}: {len(report.findings)} finding(s)"[:140]
        payload: dict[str, Any] = {
            "state": gh_state,
            "context": context,
            "description": description,
        }
        if target_url:
            payload["target_url"] = target_url

        client, owns = self._get_client()
        try:
            res = client.post(
                f"{self._api_base}/repos/{owner_repo}/statuses/{commit_sha}",
                headers=self._headers(),
                json=payload,
            )
            ok = 200 <= res.status_code < 300
            data = res.json() if ok else {}
            return GitHubPublishResult(
                action="commit_status",
                repository=owner_repo,
                target_ref=commit_sha,
                state=gh_state,
                published=ok,
                http_status=res.status_code,
                url=data.get("url") if isinstance(data, dict) else None,
                detail="Commit status published." if ok else f"GitHub returned HTTP {res.status_code}",
            )
        finally:
            if owns:
                client.close()

    def post_pr_comment(
        self,
        owner_repo: str,
        pr_number: int,
        report: UnifiedAssessmentReport,
        *,
        dashboard_url: str | None = None,
    ) -> GitHubPublishResult:
        """Post a structured 14-layer Markdown review comment onto a GitHub Pull Request."""
        body = format_pr_comment(report, dashboard_url=dashboard_url)
        client, owns = self._get_client()
        try:
            res = client.post(
                f"{self._api_base}/repos/{owner_repo}/issues/{pr_number}/comments",
                headers=self._headers(),
                json={"body": body},
            )
            ok = 200 <= res.status_code < 300
            data = res.json() if ok else {}
            return GitHubPublishResult(
                action="pr_comment",
                repository=owner_repo,
                target_ref=f"PR#{pr_number}",
                state=report.release_decision.verdict.value,
                published=ok,
                http_status=res.status_code,
                url=data.get("html_url") if isinstance(data, dict) else None,
                detail="PR review comment posted." if ok else f"GitHub returned HTTP {res.status_code}",
            )
        finally:
            if owns:
                client.close()
