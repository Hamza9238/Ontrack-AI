"""Phase 4 Security & Authentication Engine: SAST, dependencies, secrets, IaC/container config, DAST, and Auth/RBAC/IDOR testing."""

from ontrack.security.auth_engine import AuthSecurityEngine, AuthTestPolicy
from ontrack.security.checks import (
    AuthDynamicSecurityCheck,
    SecurityConfigAuditCheck,
    SecurityDastCheck,
    SecurityDeepSastAndDepsCheck,
    get_security_checks,
)
from ontrack.security.dast import DastScanner
from ontrack.security.models import (
    AuthAuditResult,
    AuthScenarioResult,
    ConfigAuditResult,
    DastProbeResult,
    DastScanResult,
    DependencyAuditResult,
    DependencyVulnerability,
    SastScanResult,
    SecretHit,
    SecretScanResult,
    SecurityIssue,
)
from ontrack.security.scanners import (
    ContainerConfigAuditor,
    DependencyAuditor,
    SastScanner,
    SecretScanner,
)

__all__ = [
    "AuthAuditResult",
    "AuthDynamicSecurityCheck",
    "AuthScenarioResult",
    "AuthSecurityEngine",
    "AuthTestPolicy",
    "ConfigAuditResult",
    "ContainerConfigAuditor",
    "DastProbeResult",
    "DastScanResult",
    "DastScanner",
    "DependencyAuditResult",
    "DependencyAuditor",
    "DependencyVulnerability",
    "SastScanResult",
    "SastScanner",
    "SecretHit",
    "SecretScanResult",
    "SecretScanner",
    "SecurityConfigAuditCheck",
    "SecurityDastCheck",
    "SecurityDeepSastAndDepsCheck",
    "SecurityIssue",
    "get_security_checks",
]
