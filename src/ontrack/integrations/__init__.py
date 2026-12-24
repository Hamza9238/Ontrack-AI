"""Phase 12 Production Integrations: GitHub, Cloud Read-Only, CI/CD Gates, Scheduler, Notifications, and Fleet Management."""

from ontrack.integrations.cicd import (
    evaluate_release_gate,
    export_sarif,
    generate_cicd_template,
)
from ontrack.integrations.cloud import (
    AwsReadOnlyConnector,
    AzureReadOnlyConnector,
    CloudReadOnlyConnector,
    CloudSnapshotFileConnector,
    GcpReadOnlyConnector,
    get_cloud_connector,
)
from ontrack.integrations.fleet import FleetManager, load_fleet_manifest
from ontrack.integrations.github import (
    GitHubIntegrationClient,
    format_pr_comment,
    parse_github_webhook,
    verify_github_signature,
)
from ontrack.integrations.models import (
    CloudInspectionResult,
    FleetManifest,
    FleetProjectEntry,
    FleetProjectResult,
    FleetReadinessReport,
    GitHubPublishResult,
    GitHubWebhookEvent,
    NotificationChannelConfig,
    NotificationChannelType,
    NotificationDeliveryResult,
    NotificationTrigger,
    ReleaseGatePolicy,
    ReleaseGateResult,
    ScheduledScanJob,
    ScheduledScanRunResult,
)
from ontrack.integrations.notifications import NotificationDispatcher
from ontrack.integrations.scheduler import CronExpression, ScanScheduler

__all__ = [
    "AwsReadOnlyConnector",
    "AzureReadOnlyConnector",
    "CloudInspectionResult",
    "CloudReadOnlyConnector",
    "CloudSnapshotFileConnector",
    "CronExpression",
    "FleetManager",
    "FleetManifest",
    "FleetProjectEntry",
    "FleetProjectResult",
    "FleetReadinessReport",
    "GcpReadOnlyConnector",
    "GitHubIntegrationClient",
    "GitHubPublishResult",
    "GitHubWebhookEvent",
    "NotificationChannelConfig",
    "NotificationChannelType",
    "NotificationDeliveryResult",
    "NotificationDispatcher",
    "NotificationTrigger",
    "ReleaseGatePolicy",
    "ReleaseGateResult",
    "ScanScheduler",
    "ScheduledScanJob",
    "ScheduledScanRunResult",
    "evaluate_release_gate",
    "export_sarif",
    "format_pr_comment",
    "generate_cicd_template",
    "get_cloud_connector",
    "load_fleet_manifest",
    "parse_github_webhook",
    "verify_github_signature",
]
