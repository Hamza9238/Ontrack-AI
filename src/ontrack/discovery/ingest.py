"""Project input ingestion: local directory, ZIP archive, or Git repository URL."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Iterator
import zipfile

from ontrack.domain.discovery import InputSourceType


@dataclass(frozen=True)
class ProjectWorkspace:
    """Resolved local filesystem root for a project being scanned."""

    project_name: str
    source_type: InputSourceType
    source_location: str
    root_path: Path
    is_temporary: bool = False


def _is_git_url(target: str) -> bool:
    lowered = target.lower()
    return (
        lowered.startswith("https://")
        or lowered.startswith("http://")
        or lowered.startswith("git@")
        or lowered.startswith("ssh://")
        or lowered.endswith(".git")
    )


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> Path:
    """Safely extract a ZIP archive while preventing zip-slip path traversal."""
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            member_path = (dest_resolved / member.filename).resolve()
            if not str(member_path).startswith(str(dest_resolved)):
                raise ValueError(
                    f"Unsafe path detected inside ZIP archive: {member.filename}"
                )
        zf.extractall(dest_resolved)

    # Unwrap single top-level directory commonly created by GitHub ZIP downloads
    entries = [p for p in dest_resolved.iterdir() if p.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest_resolved


@contextmanager
def open_project_source(target: str | Path) -> Iterator[ProjectWorkspace]:
    """
    Open a project from a local directory, ZIP file, or Git repository URL.

    Temporary workspaces (ZIP extractions or Git clones) are automatically cleaned up.
    """
    target_str = str(target).strip()

    if _is_git_url(target_str) and not Path(target_str).exists():
        tmp_dir = Path(tempfile.mkdtemp(prefix="ontrack_git_"))
        try:
            repo_name = target_str.rstrip("/").split("/")[-1]
            if repo_name.endswith(".git"):
                repo_name = repo_name[:-4]
            clone_dest = tmp_dir / (repo_name or "repository")
            result = subprocess.run(
                ["git", "clone", "--depth", "1", target_str, str(clone_dest)],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if result.returncode != 0:
                raise RuntimeError(
                    f"Failed to clone repository '{target_str}': {result.stderr.strip()}"
                )
            yield ProjectWorkspace(
                project_name=repo_name or "repository",
                source_type=InputSourceType.GIT_REPOSITORY,
                source_location=target_str,
                root_path=clone_dest.resolve(),
                is_temporary=True,
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return

    path = Path(target_str).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"Project target does not exist: {target_str}")

    if path.is_file() and path.suffix.lower() == ".zip":
        tmp_dir = Path(tempfile.mkdtemp(prefix="ontrack_zip_"))
        try:
            extracted_root = _safe_extract_zip(path, tmp_dir)
            yield ProjectWorkspace(
                project_name=path.stem,
                source_type=InputSourceType.ZIP_ARCHIVE,
                source_location=str(path),
                root_path=extracted_root,
                is_temporary=True,
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return

    if path.is_dir():
        yield ProjectWorkspace(
            project_name=path.name,
            source_type=InputSourceType.LOCAL_DIRECTORY,
            source_location=str(path),
            root_path=path,
            is_temporary=False,
        )
        return

    raise ValueError(
        f"Unsupported project source '{target_str}'. Provide a directory, .zip archive, or Git URL."
    )
