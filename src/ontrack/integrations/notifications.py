"""Phase 12 Outbound Notification Dispatcher (Slack, Teams, HMAC-signed Webhooks, and SMTP Email)."""

from __future__ import annotations

from email.message import EmailMessage
import hashlib
import hmac
import json
import smtplib
from typing import Any, Callable

import httpx

from ontrack.domain.models import ReadinessVerdict, Severity, UnifiedAssessmentReport
from ontrack.integrations.models import (
    NotificationChannelConfig,
    NotificationChannelType,
    NotificationDeliveryResult,
    NotificationTrigger,
)

SmtpSender = Callable[[NotificationChannelConfig, EmailMessage], None]


def _should_notify(
    trigger: NotificationTrigger,
    report: UnifiedAssessmentReport,
    previous_verdict: ReadinessVerdict | None,
) -> tuple[bool, str]:
    verdict = report.release_decision.verdict
    by_sev = report.findings_by_severity()
    if trigger == NotificationTrigger.ALWAYS:
        return True, "Trigger policy is ALWAYS."
    if trigger == NotificationTrigger.BLOCKED_ONLY:
        if verdict == ReadinessVerdict.BLOCKED:
            return True, "Verdict is BLOCKED."
        return False, f"Skipped (verdict is {verdict.value}, trigger=blocked_only)."
    if trigger == NotificationTrigger.VERDICT_CHANGED:
        if previous_verdict is None or previous_verdict != verdict:
            return True, f"Verdict changed ({previous_verdict} -> {verdict.value})."
        return False, f"Skipped (verdict unchanged at {verdict.value})."
    if trigger == NotificationTrigger.CRITICAL_OR_HIGH:
        if by_sev[Severity.CRITICAL] or by_sev[Severity.HIGH]:
            return True, "Critical or high findings detected."
        return False, "Skipped (no critical/high findings)."
    return True, ""


def _build_payload(
    channel: NotificationChannelConfig,
    report: UnifiedAssessmentReport,
    previous_verdict: ReadinessVerdict | None,
    dashboard_url: str | None,
) -> dict[str, Any]:
    rd = report.release_decision
    by_sev = report.findings_by_severity()
    summary_line = (
        f"OnTrack AI Audit [{report.project.project_name}]: {rd.verdict.value} "
        f"({len(by_sev[Severity.CRITICAL])} critical, {len(by_sev[Severity.HIGH])} high, "
        f"{len(report.findings)} total)"
    )

    if channel.channel_type == NotificationChannelType.SLACK:
        blocks: list[dict[str, Any]] = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"OnTrack AI: {report.project.project_name} — {rd.verdict.value}"},
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Release Decision:* `{rd.verdict.value}`\n"
                        f"*Findings:* {len(by_sev[Severity.CRITICAL])} Critical · "
                        f"{len(by_sev[Severity.HIGH])} High · "
                        f"{len(by_sev[Severity.MEDIUM])} Medium · {len(by_sev[Severity.LOW])} Low\n"
                        f"*Summary:* {rd.summary}"
                    ),
                },
            },
        ]
        if rd.blocking_reasons:
            blocks.append(
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": "*Top Blockers:*\n" + "\n".join(f"• {b}" for b in rd.blocking_reasons[:5]),
                    },
                }
            )
        if dashboard_url:
            blocks.append(
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"<{dashboard_url}|View Interactive 14-Layer Report>"},
                }
            )
        return {"text": summary_line, "blocks": blocks}

    if channel.channel_type == NotificationChannelType.TEAMS:
        color = "D63638" if rd.verdict == ReadinessVerdict.BLOCKED else ("2EB886" if rd.verdict == ReadinessVerdict.READY else "EAB308")
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color,
            "summary": summary_line,
            "sections": [
                {
                    "activityTitle": f"OnTrack AI — {report.project.project_name}",
                    "activitySubtitle": f"Verdict: {rd.verdict.value}",
                    "text": rd.summary,
                    "facts": [
                        {"name": "Critical", "value": str(len(by_sev[Severity.CRITICAL]))},
                        {"name": "High", "value": str(len(by_sev[Severity.HIGH]))},
                        {"name": "Total Findings", "value": str(len(report.findings))},
                    ],
                }
            ],
        }

    # Generic webhook JSON contract
    return {
        "event": "ontrack.audit.completed",
        "project": report.project.project_name,
        "report_id": report.report_id,
        "verdict": rd.verdict.value,
        "previous_verdict": previous_verdict.value if previous_verdict else None,
        "summary": rd.summary,
        "findings": {
            "total": len(report.findings),
            "critical": len(by_sev[Severity.CRITICAL]),
            "high": len(by_sev[Severity.HIGH]),
            "medium": len(by_sev[Severity.MEDIUM]),
            "low": len(by_sev[Severity.LOW]),
        },
        "blocking_reasons": list(rd.blocking_reasons[:10]),
        "dashboard_url": dashboard_url,
    }


def _default_smtp_send(channel: NotificationChannelConfig, msg: EmailMessage) -> None:
    if not channel.smtp_host:
        raise ValueError("smtp_host is required for live email delivery.")
    with smtplib.SMTP(channel.smtp_host, channel.smtp_port, timeout=15) as server:
        server.send_message(msg)


class NotificationDispatcher:
    """Delivers audit notifications across Slack, Teams, HMAC-signed Webhooks, and SMTP Email."""

    def __init__(
        self,
        *,
        http_client: httpx.Client | None = None,
        smtp_sender: SmtpSender | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._http_client = http_client
        self._smtp_sender = smtp_sender or _default_smtp_send
        self._timeout = timeout_seconds

    def dispatch(
        self,
        report: UnifiedAssessmentReport,
        channels: list[NotificationChannelConfig],
        *,
        previous_verdict: ReadinessVerdict | None = None,
        dashboard_url: str | None = None,
        dry_run: bool = False,
    ) -> list[NotificationDeliveryResult]:
        results: list[NotificationDeliveryResult] = []
        for ch in channels:
            if not ch.enabled:
                results.append(
                    NotificationDeliveryResult(
                        channel_id=ch.channel_id,
                        channel_type=ch.channel_type,
                        target=ch.target,
                        skipped=True,
                        detail="Channel disabled.",
                    )
                )
                continue

            should, reason = _should_notify(ch.trigger, report, previous_verdict)
            if not should:
                results.append(
                    NotificationDeliveryResult(
                        channel_id=ch.channel_id,
                        channel_type=ch.channel_type,
                        target=ch.target,
                        skipped=True,
                        detail=reason,
                    )
                )
                continue

            payload = _build_payload(ch, report, previous_verdict, dashboard_url)
            raw_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
            digest = hashlib.sha256(raw_bytes).hexdigest()

            if dry_run:
                results.append(
                    NotificationDeliveryResult(
                        channel_id=ch.channel_id,
                        channel_type=ch.channel_type,
                        target=ch.target,
                        skipped=False,
                        delivered=False,
                        payload_sha256=digest,
                        detail=f"Dry-run validated ({reason}).",
                    )
                )
                continue

            if ch.channel_type == NotificationChannelType.EMAIL:
                try:
                    msg = EmailMessage()
                    msg["Subject"] = f"[OnTrack AI] {report.project.project_name}: {report.release_decision.verdict.value}"
                    msg["From"] = ch.smtp_from
                    msg["To"] = ch.target
                    msg.set_content(json.dumps(payload, indent=2))
                    self._smtp_sender(ch, msg)
                    results.append(
                        NotificationDeliveryResult(
                            channel_id=ch.channel_id,
                            channel_type=ch.channel_type,
                            target=ch.target,
                            delivered=True,
                            payload_sha256=digest,
                            detail="Email sent via SMTP.",
                        )
                    )
                except Exception as exc:
                    results.append(
                        NotificationDeliveryResult(
                            channel_id=ch.channel_id,
                            channel_type=ch.channel_type,
                            target=ch.target,
                            delivered=False,
                            payload_sha256=digest,
                            detail=f"SMTP delivery failed: {exc}",
                        )
                    )
                continue

            # HTTP webhook delivery (Slack / Teams / Generic HMAC-signed Webhook)
            headers = {"Content-Type": "application/json", "User-Agent": "OnTrack-AI-Notifier/1.0"}
            if ch.signing_secret:
                sig = hmac.new(
                    ch.signing_secret.encode("utf-8"),
                    raw_bytes,
                    hashlib.sha256,
                ).hexdigest()
                headers["X-OnTrack-Signature-256"] = f"sha256={sig}"

            client = self._http_client or httpx.Client(timeout=self._timeout)
            owns = self._http_client is None
            try:
                res = client.post(ch.target, content=raw_bytes, headers=headers)
                ok = 200 <= res.status_code < 300
                results.append(
                    NotificationDeliveryResult(
                        channel_id=ch.channel_id,
                        channel_type=ch.channel_type,
                        target=ch.target,
                        delivered=ok,
                        http_status=res.status_code,
                        payload_sha256=digest,
                        detail="Delivered." if ok else f"Endpoint returned HTTP {res.status_code}.",
                    )
                )
            except Exception as exc:
                results.append(
                    NotificationDeliveryResult(
                        channel_id=ch.channel_id,
                        channel_type=ch.channel_type,
                        target=ch.target,
                        delivered=False,
                        payload_sha256=digest,
                        detail=f"Webhook delivery error: {exc}",
                    )
                )
            finally:
                if owns:
                    client.close()
        return results
