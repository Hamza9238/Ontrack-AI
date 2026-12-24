"""Phase 12 Scheduled Scans Engine: 5-field UTC cron evaluator and due-job executor."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ontrack.agents.workflow import MultiAgentWorkflow
from ontrack.domain.models import ReadinessVerdict
from ontrack.integrations.models import ScheduledScanJob, ScheduledScanRunResult
from ontrack.integrations.notifications import NotificationDispatcher
from ontrack.orchestrator.engine import AuditOrchestrator

_CRON_ALIASES: dict[str, str] = {
    "@hourly": "0 * * * *",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@weekly": "0 0 * * 0",
    "@monthly": "0 0 1 * *",
}


def _parse_cron_field(field: str, low: int, high: int, *, allow_sunday_7: bool = False) -> set[int]:
    values: set[int] = set()
    for part in field.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Empty token in cron field '{field}'.")
        step = 1
        if "/" in part:
            base, step_str = part.split("/", 1)
            step = int(step_str)
            if step <= 0:
                raise ValueError(f"Cron step must be positive in '{part}'.")
        else:
            base = part

        if base == "*":
            start, end = low, high
        elif "-" in base:
            s_str, e_str = base.split("-", 1)
            start, end = int(s_str), int(e_str)
        else:
            start = end = int(base)

        max_allowed = high + 1 if allow_sunday_7 else high
        if start < low or end > max_allowed or start > end:
            raise ValueError(f"Cron value out of range [{low}-{high}] in '{part}'.")

        for val in range(start, end + 1, step):
            values.add(0 if (allow_sunday_7 and val == 7) else val)
    return values


@dataclass(frozen=True)
class CronExpression:
    """Dependency-free 5-field UTC cron expression parser (minute hour dom month dow)."""

    raw: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]  # 0=Sunday .. 6=Saturday

    @classmethod
    def parse(cls, expression: str) -> CronExpression:
        expr = _CRON_ALIASES.get(expression.strip().lower(), expression.strip())
        parts = expr.split()
        if len(parts) != 5:
            raise ValueError(
                f"Expected 5-field cron expression ('min hour dom mon dow'), got '{expression}'."
            )
        return cls(
            raw=expression.strip(),
            minutes=frozenset(_parse_cron_field(parts[0], 0, 59)),
            hours=frozenset(_parse_cron_field(parts[1], 0, 23)),
            days_of_month=frozenset(_parse_cron_field(parts[2], 1, 31)),
            months=frozenset(_parse_cron_field(parts[3], 1, 12)),
            days_of_week=frozenset(_parse_cron_field(parts[4], 0, 6, allow_sunday_7=True)),
        )

    def matches(self, dt: datetime) -> bool:
        utc = dt.astimezone(timezone.utc)
        # Python weekday(): Monday=0..Sunday=6 -> Cron dow: Sunday=0, Monday=1..Saturday=6
        cron_dow = (utc.weekday() + 1) % 7
        return (
            utc.minute in self.minutes
            and utc.hour in self.hours
            and utc.day in self.days_of_month
            and utc.month in self.months
            and cron_dow in self.days_of_week
        )

    def next_run_after(self, dt: datetime) -> datetime:
        """Compute the next UTC trigger timestamp strictly after `dt`."""
        cur = dt.astimezone(timezone.utc).replace(second=0, microsecond=0) + timedelta(minutes=1)
        limit = cur + timedelta(days=366 * 4)
        while cur <= limit:
            if cur.month not in self.months:
                next_month = cur.month + 1
                year = cur.year + (1 if next_month > 12 else 0)
                cur = cur.replace(year=year, month=((next_month - 1) % 12) + 1, day=1, hour=0, minute=0)
                continue
            cron_dow = (cur.weekday() + 1) % 7
            if cur.day not in self.days_of_month or cron_dow not in self.days_of_week:
                cur = (cur + timedelta(days=1)).replace(hour=0, minute=0)
                continue
            if cur.hour not in self.hours:
                cur = (cur + timedelta(hours=1)).replace(minute=0)
                continue
            if cur.minute not in self.minutes:
                cur += timedelta(minutes=1)
                continue
            return cur
        raise ValueError(f"Could not find next trigger time for cron '{self.raw}'.")

    def upcoming_runs(self, start: datetime, count: int = 5) -> list[datetime]:
        runs: list[datetime] = []
        cursor = start
        for _ in range(count):
            nxt = self.next_run_after(cursor)
            runs.append(nxt)
            cursor = nxt
        return runs

    def is_due(self, last_run_at: datetime | None, now: datetime) -> bool:
        now_utc = now.astimezone(timezone.utc).replace(second=0, microsecond=0)
        if last_run_at is None:
            return True
        next_scheduled = self.next_run_after(last_run_at)
        return next_scheduled <= now_utc


class ScanScheduler:
    """Evaluates due scheduled scan jobs, executes audits, and dispatches outbound alerts."""

    def __init__(self, *, dispatcher: NotificationDispatcher | None = None) -> None:
        self._dispatcher = dispatcher or NotificationDispatcher()

    def get_due_jobs(
        self,
        jobs: list[ScheduledScanJob],
        *,
        now: datetime | None = None,
    ) -> list[ScheduledScanJob]:
        ref_now = now or datetime.now(timezone.utc)
        due: list[ScheduledScanJob] = []
        for job in jobs:
            if not job.enabled:
                continue
            cron = CronExpression.parse(job.cron_expression)
            if cron.is_due(job.last_run_at, ref_now):
                due.append(job)
        return due

    def run_due_jobs(
        self,
        jobs: list[ScheduledScanJob],
        *,
        now: datetime | None = None,
        dry_run_notifications: bool = False,
    ) -> list[ScheduledScanRunResult]:
        ref_now = now or datetime.now(timezone.utc)
        results: list[ScheduledScanRunResult] = []
        for job in self.get_due_jobs(jobs, now=ref_now):
            prev_verdict = job.last_verdict
            phase_flags = {
                "enable_functional": job.all_phases,
                "enable_security": job.all_phases,
                "enable_arch_db": job.all_phases,
                "enable_performance": job.all_phases,
                "enable_devops": job.all_phases,
                "enable_observability": job.all_phases,
            }
            try:
                if job.mode == "multi_agent":
                    report = MultiAgentWorkflow(**phase_flags).run(job.source_uri).assessment_report
                else:
                    report = AuditOrchestrator(**phase_flags).audit_workspace_path(job.source_uri)

                notif_results = (
                    self._dispatcher.dispatch(
                        report,
                        job.channels,
                        previous_verdict=prev_verdict,
                        dry_run=dry_run_notifications,
                    )
                    if job.channels
                    else []
                )
                job.last_run_at = ref_now
                job.last_verdict = report.release_decision.verdict
                results.append(
                    ScheduledScanRunResult(
                        job_id=job.job_id,
                        project_name=job.project_name,
                        executed_at=ref_now,
                        verdict=report.release_decision.verdict,
                        previous_verdict=prev_verdict,
                        findings_total=len(report.findings),
                        notifications=notif_results,
                    )
                )
            except Exception as exc:
                results.append(
                    ScheduledScanRunResult(
                        job_id=job.job_id,
                        project_name=job.project_name,
                        executed_at=ref_now,
                        verdict=ReadinessVerdict.BLOCKED,
                        previous_verdict=prev_verdict,
                        error=str(exc),
                    )
                )
        return results
