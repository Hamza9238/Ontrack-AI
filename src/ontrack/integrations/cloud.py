"""Phase 12 Read-Only Cloud Provider Connectors (AWS, GCP, Azure, and exported snapshot files)."""

from __future__ import annotations

from abc import ABC, abstractmethod
import importlib.util
import json
from pathlib import Path
from typing import Any

from ontrack.devops.models import CloudSnapshot
from ontrack.integrations.models import CloudInspectionResult


class CloudReadOnlyConnector(ABC):
    """Base contract for strictly read-only cloud account configuration inspectors."""

    provider: str = "generic"
    read_only: bool = True

    @abstractmethod
    def inspect(
        self,
        *,
        raw_inventory: dict[str, Any] | None = None,
        region: str = "",
        account_id: str = "",
    ) -> CloudInspectionResult:
        """Inspect cloud configuration (read-only) and normalize to CloudSnapshot."""


class AwsReadOnlyConnector(CloudReadOnlyConnector):
    """Read-only AWS posture normalizer (supports live boto3 read-only APIs or exported AWS CLI JSON)."""

    provider = "aws"
    read_only = True

    def normalize_inventory(
        self,
        inventory: dict[str, Any],
        *,
        account_id: str = "",
        region: str = "",
    ) -> CloudSnapshot:
        """Normalize AWS IAM/S3/RDS/SecretsManager/ECS read-only JSON into a CloudSnapshot."""
        wildcard_iam: list[str] = []
        for pol in inventory.get("iam_policies", []):
            if not isinstance(pol, dict):
                continue
            name = str(pol.get("PolicyName") or pol.get("name") or "unnamed-policy")
            doc = pol.get("Document") or pol.get("document") or {}
            stmts = doc.get("Statement", []) if isinstance(doc, dict) else []
            if isinstance(stmts, dict):
                stmts = [stmts]
            for st in stmts:
                if not isinstance(st, dict) or st.get("Effect") != "Allow":
                    continue
                actions = st.get("Action", [])
                resources = st.get("Resource", [])
                if isinstance(actions, str):
                    actions = [actions]
                if isinstance(resources, str):
                    resources = [resources]
                if "*" in actions and "*" in resources:
                    wildcard_iam.append(name)
                    break

        public_buckets = [
            str(b.get("Name") or b.get("name"))
            for b in inventory.get("s3_buckets", [])
            if isinstance(b, dict) and (b.get("public") or not b.get("block_public_access", True))
        ]
        rds_list = [r for r in inventory.get("rds_instances", []) if isinstance(r, dict)]
        unencrypted_dbs = [
            str(r.get("DBInstanceIdentifier") or r.get("name") or "rds")
            for r in rds_list
            if not r.get("StorageEncrypted", True)
        ]
        multi_az = all(bool(r.get("MultiAZ", True)) for r in rds_list) if rds_list else bool(inventory.get("multi_az_enabled", True))
        backups = all(int(r.get("BackupRetentionPeriod", 7) or 0) > 0 for r in rds_list) if rds_list else bool(inventory.get("automated_backups_enabled", True))

        return CloudSnapshot(
            provider="aws",
            account_id=str(inventory.get("account_id") or account_id),
            region=str(inventory.get("region") or region or "us-east-1"),
            iam_wildcard_policies=wildcard_iam,
            public_storage_buckets=public_buckets,
            unencrypted_databases=unencrypted_dbs,
            multi_az_enabled=multi_az,
            automated_backups_enabled=backups,
            secret_manager_used=bool(inventory.get("secrets_manager_enabled", True)),
            health_checks_configured=bool(inventory.get("alb_health_checks_configured", True)),
        )

    def inspect(
        self,
        *,
        raw_inventory: dict[str, Any] | None = None,
        region: str = "",
        account_id: str = "",
    ) -> CloudInspectionResult:
        if raw_inventory is not None:
            snap = self.normalize_inventory(raw_inventory, account_id=account_id, region=region)
            return CloudInspectionResult(provider="aws", read_only=True, connected=True, snapshot=snap)

        if importlib.util.find_spec("boto3") is None:
            return CloudInspectionResult(
                provider="aws",
                read_only=True,
                connected=False,
                skip_reason=(
                    "AWS SDK (`boto3`) is not installed; provide an exported read-only AWS inventory JSON "
                    "or install `boto3` with read-only IAM credentials."
                ),
            )
        try:
            import boto3  # type: ignore[import-not-found]

            sts = boto3.client("sts")
            identity = sts.get_caller_identity()
            acct = str(identity.get("Account") or account_id)
            rds = boto3.client("rds", region_name=region or None)
            dbs = rds.describe_db_instances().get("DBInstances", [])
            snap = self.normalize_inventory(
                {"account_id": acct, "region": region, "rds_instances": dbs},
                account_id=acct,
                region=region,
            )
            return CloudInspectionResult(provider="aws", read_only=True, connected=True, snapshot=snap)
        except Exception as exc:
            return CloudInspectionResult(
                provider="aws",
                read_only=True,
                connected=False,
                skip_reason=f"Read-only AWS inspection could not authenticate: {exc}",
            )


class GcpReadOnlyConnector(CloudReadOnlyConnector):
    """Read-only GCP posture normalizer (IAM bindings, GCS buckets, Cloud SQL, Secret Manager)."""

    provider = "gcp"
    read_only = True

    def normalize_inventory(
        self,
        inventory: dict[str, Any],
        *,
        account_id: str = "",
        region: str = "",
    ) -> CloudSnapshot:
        wildcard_iam = [
            str(b.get("role") or "roles/owner")
            for b in inventory.get("iam_bindings", [])
            if isinstance(b, dict)
            and str(b.get("role", "")) in {"roles/owner", "roles/editor"}
            and any(m in {"allUsers", "allAuthenticatedUsers"} for m in (b.get("members") or []))
        ]
        public_buckets = [
            str(b.get("name"))
            for b in inventory.get("gcs_buckets", [])
            if isinstance(b, dict) and b.get("public_access_prevention") != "enforced" and b.get("all_users_readable", False)
        ]
        sql_list = [s for s in inventory.get("cloud_sql_instances", []) if isinstance(s, dict)]
        multi_az = all(str(s.get("availabilityType", "REGIONAL")).upper() == "REGIONAL" for s in sql_list) if sql_list else True
        backups = all(bool((s.get("backupConfiguration") or {}).get("enabled", True)) for s in sql_list) if sql_list else True

        return CloudSnapshot(
            provider="gcp",
            account_id=str(inventory.get("project_id") or account_id),
            region=str(inventory.get("region") or region or "us-central1"),
            iam_wildcard_policies=wildcard_iam,
            public_storage_buckets=public_buckets,
            unencrypted_databases=[],
            multi_az_enabled=multi_az,
            automated_backups_enabled=backups,
            secret_manager_used=bool(inventory.get("secret_manager_enabled", True)),
            health_checks_configured=bool(inventory.get("health_checks_configured", True)),
        )

    def inspect(
        self,
        *,
        raw_inventory: dict[str, Any] | None = None,
        region: str = "",
        account_id: str = "",
    ) -> CloudInspectionResult:
        if raw_inventory is not None:
            snap = self.normalize_inventory(raw_inventory, account_id=account_id, region=region)
            return CloudInspectionResult(provider="gcp", read_only=True, connected=True, snapshot=snap)
        return CloudInspectionResult(
            provider="gcp",
            read_only=True,
            connected=False,
            skip_reason=(
                "No GCP read-only inventory or `google-cloud` credentials supplied; "
                "export read-only gcloud asset inventory JSON to verify GCP posture."
            ),
        )


class AzureReadOnlyConnector(CloudReadOnlyConnector):
    """Read-only Azure posture normalizer (RBAC, Storage Accounts, Azure SQL/Postgres, Key Vault)."""

    provider = "azure"
    read_only = True

    def normalize_inventory(
        self,
        inventory: dict[str, Any],
        *,
        account_id: str = "",
        region: str = "",
    ) -> CloudSnapshot:
        wildcard_iam = [
            str(r.get("assignment_name") or r.get("role") or "Owner")
            for r in inventory.get("role_assignments", [])
            if isinstance(r, dict) and str(r.get("role", "")).lower() == "owner" and r.get("scope") == "/"
        ]
        public_buckets = [
            str(sa.get("name"))
            for sa in inventory.get("storage_accounts", [])
            if isinstance(sa, dict) and bool(sa.get("allow_blob_public_access", False))
        ]
        dbs = [d for d in inventory.get("databases", []) if isinstance(d, dict)]
        unencrypted = [
            str(d.get("name"))
            for d in dbs
            if not bool(d.get("tde_enabled", True))
        ]
        return CloudSnapshot(
            provider="azure",
            account_id=str(inventory.get("subscription_id") or account_id),
            region=str(inventory.get("region") or region or "eastus"),
            iam_wildcard_policies=wildcard_iam,
            public_storage_buckets=public_buckets,
            unencrypted_databases=unencrypted,
            multi_az_enabled=bool(inventory.get("zone_redundant", True)),
            automated_backups_enabled=bool(inventory.get("automated_backups_enabled", True)),
            secret_manager_used=bool(inventory.get("key_vault_used", True)),
            health_checks_configured=bool(inventory.get("health_probes_configured", True)),
        )

    def inspect(
        self,
        *,
        raw_inventory: dict[str, Any] | None = None,
        region: str = "",
        account_id: str = "",
    ) -> CloudInspectionResult:
        if raw_inventory is not None:
            snap = self.normalize_inventory(raw_inventory, account_id=account_id, region=region)
            return CloudInspectionResult(provider="azure", read_only=True, connected=True, snapshot=snap)
        return CloudInspectionResult(
            provider="azure",
            read_only=True,
            connected=False,
            skip_reason=(
                "No Azure read-only inventory or `azure-identity` credentials supplied; "
                "provide a read-only `az` export JSON to verify Azure posture."
            ),
        )


class CloudSnapshotFileConnector(CloudReadOnlyConnector):
    """Loads a pre-validated read-only CloudSnapshot JSON file."""

    provider = "file"
    read_only = True

    def inspect_file(self, snapshot_path: Path | str) -> CloudInspectionResult:
        path = Path(snapshot_path)
        if not path.is_file():
            return CloudInspectionResult(
                provider="file",
                read_only=True,
                connected=False,
                skip_reason=f"Cloud snapshot file not found: {path}",
            )
        raw = json.loads(path.read_text(encoding="utf-8"))
        # Auto-dispatch if raw payload is a cloud provider inventory vs direct CloudSnapshot
        if "iam_policies" in raw or "s3_buckets" in raw or "rds_instances" in raw:
            return AwsReadOnlyConnector().inspect(raw_inventory=raw)
        if "gcs_buckets" in raw or "cloud_sql_instances" in raw or "iam_bindings" in raw:
            return GcpReadOnlyConnector().inspect(raw_inventory=raw)
        if "storage_accounts" in raw or "role_assignments" in raw:
            return AzureReadOnlyConnector().inspect(raw_inventory=raw)
        snap = CloudSnapshot.model_validate(raw)
        return CloudInspectionResult(
            provider=snap.provider,
            read_only=True,
            connected=True,
            snapshot=snap,
        )

    def inspect(
        self,
        *,
        raw_inventory: dict[str, Any] | None = None,
        region: str = "",
        account_id: str = "",
    ) -> CloudInspectionResult:
        if raw_inventory is None:
            return CloudInspectionResult(
                provider="file",
                read_only=True,
                connected=False,
                skip_reason="No snapshot payload provided.",
            )
        snap = CloudSnapshot.model_validate(raw_inventory)
        return CloudInspectionResult(provider=snap.provider, read_only=True, connected=True, snapshot=snap)


def get_cloud_connector(provider: str) -> CloudReadOnlyConnector:
    """Resolve a strictly read-only cloud connector by provider name."""
    key = provider.strip().lower()
    mapping: dict[str, CloudReadOnlyConnector] = {
        "aws": AwsReadOnlyConnector(),
        "gcp": GcpReadOnlyConnector(),
        "azure": AzureReadOnlyConnector(),
        "file": CloudSnapshotFileConnector(),
    }
    if key not in mapping:
        raise ValueError(f"Unsupported cloud provider '{provider}'. Expected one of: aws, gcp, azure, file.")
    return mapping[key]
