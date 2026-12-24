"""Phase 12 tests: GitHub webhooks/PR status, read-only cloud connectors, SARIF gate, cron scheduler, notifications, and fleet."""

from __future__ import annotations

from datetime import datetime, timezone
from email.message import EmailMessage
import hashlib
import hmac
import json
from pathlib import Path

import httpx
import pytest

from ontrack.devops.infra import InfraDeploymentAuditor
from ontrack.domain.models import ReadinessVerdict
from ontrack.integrations.cicd import (
    evaluate_release_gate,
    export_sarif,
    generate_cicd_template,
)
from ontrack.integrations.cloud import (
    AwsReadOnlyConnector,
    AzureReadOnlyConnector,
    CloudSnapshotFileConnector,
    GcpReadOnlyConnector,
)
from ontrack.integrations.fleet import FleetManager, load_fleet_manifest
from ontrack.integrations.github import (
    GitHubIntegrationClient,
    format_pr_comment,
    parse_github_webhook,
    verify_github_signature,
)
from ontrack.integrations.models import (
    NotificationChannelConfig,
    NotificationChannelType,
    NotificationTrigger,
    ReleaseGatePolicy,
    ScheduledScanJob,
)
from ontrack.integrations.notifications import NotificationDispatcher
from ontrack.integrations.scheduler import CronExpression, ScanScheduler
from ontrack.orchestrator.engine import run_audit

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_DIR = REPO_ROOT / "benchmarks" / "vulnerable_shop"


def test_github_webhook_signature_parsing_and_api_client() -> None:
    secret = "whsec_ontrack_test_secret"
    body = json.dumps(
        {
            "action": "opened",
            "repository": {
                "full_name": "acme/vulnerable-shop",
                "default_branch": "main",
                "clone_url": "https://github.com/acme/vulnerable-shop.git",
            },
            "pull_request": {
                "number": 42,
                "head": {"ref": "feat/auth-fix", "sha": "abc123def456"},
            },
            "sender": {"login": "octocat"},
        }
    ).encode("utf-8")
    good_sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

    assert verify_github_signature(body, good_sig, secret) is True
    assert verify_github_signature(body, "sha256=deadbeef", secret) is False
    assert verify_github_signature(body, None, secret) is False

    ev = parse_github_webhook("pull_request", json.loads(body), delivery_id="del-1")
    assert ev.repository == "acme/vulnerable-shop"
    assert ev.pr_number == 42
    assert ev.branch == "feat/auth-fix"
    assert ev.commit_sha == "abc123def456"

    report = run_audit(BENCHMARK_DIR)
    md = format_pr_comment(report, dashboard_url="https://ontrack.local/scans/1")
    assert "<!-- ontrack-ai-report -->" in md
    assert "BLOCKED" in md
    assert "Release Blockers" in md
    assert "System Design" in md

    posted: list[tuple[str, str, dict]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url_path = req.url.path
        if req.method == "GET" and url_path == "/repos/acme/vulnerable-shop":
            return httpx.Response(200, json={"default_branch": "main"})
        if req.method == "GET" and url_path == "/repos/acme/vulnerable-shop/branches/main/protection":
            return httpx.Response(
                200,
                json={
                    "required_pull_request_reviews": {"required_approving_review_count": 2},
                    "required_status_checks": {"strict": True, "contexts": ["ci"]},
                    "allow_force_pushes": {"enabled": False},
                    "allow_deletions": {"enabled": False},
                },
            )
        if req.method == "GET" and url_path == "/repos/acme/vulnerable-shop/environments/production":
            return httpx.Response(
                200, json={"protection_rules": [{"type": "required_reviewers"}]}
            )
        if req.method == "POST":
            posted.append((req.method, url_path, json.loads(req.content)))
            return httpx.Response(201, json={"url": "https://api.github.com/ok", "html_url": "https://github.com/ok"})
        return httpx.Response(404)

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    gh = GitHubIntegrationClient(token="ghp_test", http_client=mock_http)

    gov = gh.fetch_governance_snapshot("acme/vulnerable-shop")
    assert gov.branch_protection_enabled is True
    assert gov.required_approving_review_count == 2
    assert gov.production_environment_requires_approval is True

    st = gh.publish_commit_status("acme/vulnerable-shop", "abc123def456", report)
    assert st.published is True
    assert st.state == "failure"  # BLOCKED must map to GitHub failure

    cm = gh.post_pr_comment("acme/vulnerable-shop", 42, report)
    assert cm.published is True
    assert cm.http_status == 201
    assert len(posted) == 2


def test_cloud_readonly_connectors_aws_gcp_azure_and_file(tmp_path: Path) -> None:
    aws_inv = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "iam_policies": [
            {
                "PolicyName": "OverbroadAdminPolicy",
                "Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
            }
        ],
        "s3_buckets": [{"Name": "public-customer-exports", "block_public_access": False}],
        "rds_instances": [
            {"DBInstanceIdentifier": "orders-db", "StorageEncrypted": False, "MultiAZ": False, "BackupRetentionPeriod": 0}
        ],
        "secrets_manager_enabled": False,
    }
    aws_res = AwsReadOnlyConnector().inspect(raw_inventory=aws_inv)
    assert aws_res.read_only is True
    assert aws_res.connected is True
    assert aws_res.snapshot is not None
    assert aws_res.snapshot.iam_wildcard_policies == ["OverbroadAdminPolicy"]
    assert aws_res.snapshot.public_storage_buckets == ["public-customer-exports"]
    assert aws_res.snapshot.unencrypted_databases == ["orders-db"]
    assert aws_res.snapshot.multi_az_enabled is False

    # Feed normalized snapshot directly into Phase 7 InfraDeploymentAuditor
    hosting = InfraDeploymentAuditor().audit(BENCHMARK_DIR, cloud_snapshot=aws_res.snapshot)
    assert hosting.cloud.connected is True
    assert len(hosting.cloud.issues) >= 4

    # GCP & Azure read-only normalizers + honest disconnected fallback
    gcp_res = GcpReadOnlyConnector().inspect(
        raw_inventory={
            "project_id": "prod-gcp-1",
            "iam_bindings": [{"role": "roles/owner", "members": ["allUsers"]}],
            "gcs_buckets": [{"name": "open-gcs", "all_users_readable": True, "public_access_prevention": "inherited"}],
        }
    )
    assert gcp_res.connected is True and gcp_res.snapshot is not None
    assert gcp_res.snapshot.public_storage_buckets == ["open-gcs"]

    gcp_offline = GcpReadOnlyConnector().inspect()
    assert gcp_offline.connected is False
    assert gcp_offline.skip_reason is not None

    az_res = AzureReadOnlyConnector().inspect(
        raw_inventory={
            "subscription_id": "sub-1",
            "storage_accounts": [{"name": "blobpub", "allow_blob_public_access": True}],
            "databases": [{"name": "sqldb1", "tde_enabled": False}],
        }
    )
    assert az_res.connected is True and az_res.snapshot is not None
    assert az_res.snapshot.unencrypted_databases == ["sqldb1"]

    # File connector auto-dispatches AWS inventory JSON
    inv_file = tmp_path / "aws_inv.json"
    inv_file.write_text(json.dumps(aws_inv), encoding="utf-8")
    file_res = CloudSnapshotFileConnector().inspect_file(inv_file)
    assert file_res.connected is True and file_res.provider == "aws"


def test_cicd_release_gate_sarif_and_templates(tmp_path: Path) -> None:
    report = run_audit(BENCHMARK_DIR)
    gate = evaluate_release_gate(report, ReleaseGatePolicy(block_on_critical=True, block_on_high=True))
    assert gate.passed is False
    assert gate.exit_code == 2
    assert gate.critical_count > 0

    sarif_file = tmp_path / "ontrack.sarif"
    sarif = export_sarif(report, sarif_file)
    assert sarif["version"] == "2.1.0"
    assert sarif_file.is_file()
    run_obj = sarif["runs"][0]
    assert run_obj["tool"]["driver"]["name"] == "OnTrack AI"
    assert len(run_obj["results"]) == len(report.findings)
    assert any(r["level"] == "error" for r in run_obj["results"])

    gh_tpl = generate_cicd_template("github")
    assert "ontrack integrate gate" in gh_tpl
    assert "upload-sarif" in gh_tpl
    assert "ontrack integrate gate" in generate_cicd_template("gitlab")
    assert "ontrack integrate gate" in generate_cicd_template("generic")


def test_notifications_dispatcher_routing_hmac_and_smtp() -> None:
    report = run_audit(BENCHMARK_DIR)
    received_http: list[tuple[str, dict[str, str], bytes]] = []
    sent_emails: list[EmailMessage] = []

    def http_handler(req: httpx.Request) -> httpx.Response:
        received_http.append((str(req.url), dict(req.headers), req.content))
        return httpx.Response(200, text="ok")

    dispatcher = NotificationDispatcher(
        http_client=httpx.Client(transport=httpx.MockTransport(http_handler)),
        smtp_sender=lambda _ch, msg: sent_emails.append(msg),
    )

    channels = [
        NotificationChannelConfig(
            channel_id="slack-sec",
            channel_type=NotificationChannelType.SLACK,
            target="https://hooks.slack.test/services/123",
            trigger=NotificationTrigger.BLOCKED_ONLY,
        ),
        NotificationChannelConfig(
            channel_id="signed-hook",
            channel_type=NotificationChannelType.WEBHOOK,
            target="https://alerts.acme.test/ontrack",
            trigger=NotificationTrigger.ALWAYS,
            signing_secret="hook-secret-42",
        ),
        NotificationChannelConfig(
            channel_id="unchanged-skip",
            channel_type=NotificationChannelType.TEAMS,
            target="https://teams.acme.test/webhook",
            trigger=NotificationTrigger.VERDICT_CHANGED,
        ),
        NotificationChannelConfig(
            channel_id="email-ops",
            channel_type=NotificationChannelType.EMAIL,
            target="ops@acme.test",
            trigger=NotificationTrigger.CRITICAL_OR_HIGH,
            smtp_host="smtp.acme.test",
        ),
    ]

    results = dispatcher.dispatch(
        report,
        channels,
        previous_verdict=ReadinessVerdict.BLOCKED,
        dashboard_url="https://ontrack.acme.test/scans/1",
    )
    by_id = {r.channel_id: r for r in results}
    assert by_id["slack-sec"].delivered is True
    assert by_id["signed-hook"].delivered is True
    assert by_id["unchanged-skip"].skipped is True
    assert by_id["email-ops"].delivered is True
    assert len(sent_emails) == 1

    # Verify HMAC signature on generic webhook delivery
    hook_req = next(item for item in received_http if "alerts.acme.test" in item[0])
    sig_header = hook_req[1].get("x-ontrack-signature-256")
    expected_sig = "sha256=" + hmac.new(b"hook-secret-42", hook_req[2], hashlib.sha256).hexdigest()
    assert sig_header == expected_sig

    # Dry run validates without sending HTTP requests
    before_count = len(received_http)
    dry_res = dispatcher.dispatch(report, [channels[0]], dry_run=True)
    assert len(received_http) == before_count
    assert len(dry_res[0].payload_sha256) == 64


def test_cron_expression_and_scheduled_scan_runner() -> None:
    cron = CronExpression.parse("0 6 * * 1")  # Mondays at 06:00 UTC
    mon_6 = datetime(2026, 12, 28, 6, 0, tzinfo=timezone.utc)
    tue_6 = datetime(2026, 12, 29, 6, 0, tzinfo=timezone.utc)
    assert cron.matches(mon_6) is True
    assert cron.matches(tue_6) is False

    upcoming = cron.upcoming_runs(mon_6, count=3)
    assert len(upcoming) == 3
    assert all(dt.weekday() == 0 and dt.hour == 6 and dt.minute == 0 for dt in upcoming)

    with pytest.raises(ValueError):
        CronExpression.parse("bad cron")

    job = ScheduledScanJob(
        job_id="JOB-1",
        project_name="vulnerable_shop",
        source_uri=str(BENCHMARK_DIR),
        cron_expression="@daily",
        channels=[
            NotificationChannelConfig(
                channel_id="slack-1",
                channel_type=NotificationChannelType.SLACK,
                target="https://hooks.slack.test/1",
            )
        ],
    )
    scheduler = ScanScheduler()
    first_runs = scheduler.run_due_jobs([job], now=mon_6, dry_run_notifications=True)
    assert len(first_runs) == 1
    assert first_runs[0].verdict == ReadinessVerdict.BLOCKED
    assert job.last_run_at == mon_6

    # Immediately re-running 5 minutes later should NOT re-trigger @daily job
    too_soon = scheduler.run_due_jobs(
        [job], now=datetime(2026, 12, 28, 6, 5, tzinfo=timezone.utc), dry_run_notifications=True
    )
    assert too_soon == []


def test_multi_project_fleet_manager(tmp_path: Path) -> None:
    clean_proj = tmp_path / "clean_lib"
    (clean_proj / "tests").mkdir(parents=True)
    (clean_proj / ".github" / "workflows").mkdir(parents=True)
    (clean_proj / "README.md").write_text("# Clean Lib\nSimple documented utility.\n", encoding="utf-8")
    (clean_proj / "util.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (clean_proj / "tests" / "test_util.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    (clean_proj / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
        encoding="utf-8",
    )

    manifest_path = tmp_path / "fleet.yaml"
    manifest_path.write_text(
        f"""organization: Acme Engineering
projects:
  - project_id: shop-api
    name: Vulnerable Shop
    source_uri: "{BENCHMARK_DIR.as_posix()}"
    team: commerce
    tier: tier0
    tags: [python, fastapi]
  - project_id: clean-lib
    name: Clean Utility
    source_uri: "{clean_proj.as_posix()}"
    team: platform
    tier: tier2
    tags: [python]
""",
        encoding="utf-8",
    )

    manifest = load_fleet_manifest(manifest_path)
    report = FleetManager().run_fleet(manifest)
    assert report.organization == "Acme Engineering"
    assert report.total_projects == 2
    assert report.blocked_count == 1
    assert report.total_critical > 0
    assert "security" in report.layer_failure_heatmap
    assert len(report.top_recurring_rules) > 0

    commerce_only = FleetManager().run_fleet(manifest, team_filter="commerce")
    assert commerce_only.total_projects == 1
    assert commerce_only.projects[0].project_id == "shop-api"
