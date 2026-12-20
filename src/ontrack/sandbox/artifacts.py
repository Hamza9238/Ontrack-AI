"""Deterministic artifact storage, integrity hashing, and EvidenceRecord bridging."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shutil

from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import EvidenceRecord
from ontrack.sandbox.models import CollectedArtifact, SandboxExecutionResult

_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_segment(value: str) -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", value.strip()).strip("._")
    return cleaned[:64] or "step"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class ArtifactStore:
    """
    Manages isolated per-run artifact directories and hashes every collected artifact.

    Guards against symlink escapes and disk exhaustion (via max_artifact_bytes).
    """

    def __init__(self, base_dir: Path | str = Path(".ontrack-artifacts")) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def prepare_step_dirs(self, run_id: str, step_id: str) -> tuple[Path, Path]:
        """
        Create and return (step_dir, container_output_dir) for a sandbox step.

        `container_output_dir` is mounted at `/artifacts` inside the container.
        """
        step_dir = self.base_dir / _sanitize_segment(run_id) / _sanitize_segment(step_id)
        container_out = step_dir / "files"
        container_out.mkdir(parents=True, exist_ok=True)
        return step_dir, container_out

    def record_execution(
        self,
        step_dir: Path,
        container_out: Path,
        result: SandboxExecutionResult,
    ) -> SandboxExecutionResult:
        """
        Persist stdout/stderr logs, index & hash files produced in `/artifacts`,
        and write `execution_result.json`.
        """
        step_dir.mkdir(parents=True, exist_ok=True)
        stdout_path = step_dir / "stdout.log"
        stderr_path = step_dir / "stderr.log"
        stdout_path.write_text(result.stdout, encoding="utf-8", errors="replace")
        stderr_path.write_text(result.stderr, encoding="utf-8", errors="replace")

        collected: list[CollectedArtifact] = []
        for log_name, log_path, truncated in (
            ("stdout.log", stdout_path, result.stdout_truncated),
            ("stderr.log", stderr_path, result.stderr_truncated),
        ):
            collected.append(
                CollectedArtifact(
                    relative_path=log_name,
                    stored_path=str(log_path),
                    size_bytes=log_path.stat().st_size,
                    sha256=_sha256_file(log_path),
                    truncated=truncated,
                )
            )

        total_collected_bytes = 0
        max_bytes = result.limits.max_artifact_bytes
        out_resolved = container_out.resolve()

        if out_resolved.exists():
            for candidate in sorted(out_resolved.rglob("*")):
                if candidate.is_symlink():
                    # Remove unsafe symlinks created by untrusted container code
                    candidate.unlink(missing_ok=True)
                    continue
                if not candidate.is_file():
                    continue
                resolved = candidate.resolve()
                if not str(resolved).startswith(str(out_resolved)):
                    continue

                size = resolved.stat().st_size
                if total_collected_bytes + size > max_bytes:
                    # Enforce artifact disk budget
                    resolved.unlink(missing_ok=True)
                    continue
                total_collected_bytes += size
                rel = f"files/{resolved.relative_to(out_resolved).as_posix()}"
                collected.append(
                    CollectedArtifact(
                        relative_path=rel,
                        stored_path=str(resolved),
                        size_bytes=size,
                        sha256=_sha256_file(resolved),
                    )
                )

        updated = result.model_copy(
            update={
                "artifact_dir": str(step_dir),
                "artifacts": collected,
            }
        )
        meta_path = step_dir / "execution_result.json"
        meta_path.write_text(updated.model_dump_json(indent=2), encoding="utf-8")
        return updated

    def cleanup_run(self, run_id: str) -> None:
        """Delete all stored artifacts for a run ID."""
        target = self.base_dir / _sanitize_segment(run_id)
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)

    @staticmethod
    def to_evidence_record(
        *,
        evidence_id: str,
        layer: EngineeringLayer,
        tool_name: str,
        check_id: str,
        verification_mode: VerificationMode,
        summary: str,
        result: SandboxExecutionResult,
    ) -> EvidenceRecord:
        """Convert a SandboxExecutionResult into a deterministic EvidenceRecord."""
        raw_parts = [
            f"status={result.status.value} exit_code={result.exit_code} timed_out={result.timed_out} duration={result.duration_seconds:.2f}s",
            f"image={result.image} network={result.network_policy.value}",
            f"limits=memory:{result.limits.memory_mb}m cpus:{result.limits.cpus} pids:{result.limits.pids_limit}",
        ]
        if result.error_message:
            raw_parts.append(f"error={result.error_message}")
        if result.stdout:
            raw_parts.append("--- STDOUT ---\n" + result.stdout[:4000])
        if result.stderr:
            raw_parts.append("--- STDERR ---\n" + result.stderr[:4000])

        return EvidenceRecord.create(
            evidence_id=evidence_id,
            layer=layer,
            tool_name=tool_name,
            check_id=check_id,
            verification_mode=verification_mode,
            summary=summary,
            raw_output="\n".join(raw_parts),
            structured_data={
                "run_id": result.run_id,
                "step_id": result.step_id,
                "container_name": result.container_name,
                "image": result.image,
                "status": result.status.value,
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "duration_seconds": result.duration_seconds,
                "network_policy": result.network_policy.value,
                "limits": result.limits.model_dump(),
                "artifact_count": len(result.artifacts),
                "artifacts": [a.model_dump() for a in result.artifacts],
            },
            artifact_path=result.artifact_dir,
        )
