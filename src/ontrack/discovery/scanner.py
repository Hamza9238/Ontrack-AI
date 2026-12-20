"""Main Phase 1 Project Discovery & Structure Scanner."""

from __future__ import annotations

from collections import Counter
import os
from pathlib import Path

from ontrack.discovery.dependencies import collect_dependencies
from ontrack.discovery.frameworks import detect_frameworks_and_infra
from ontrack.discovery.ingest import ProjectWorkspace, open_project_source
from ontrack.discovery.languages import CODE_LANGUAGES, detect_language
from ontrack.domain.discovery import (
    LanguageStat,
    ProjectProfile,
    ProjectStructureReport,
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        "env",
        ".tox",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        "coverage",
        ".ontrack-reports",
        ".ontrack-artifacts",
        ".idea",
        ".vscode",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".webp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyc",
        ".pyo",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".sqlite",
        ".db",
        ".mp4",
        ".mp3",
    }
)

MAX_TEXT_FILE_BYTES = 1_500_000


def _count_lines(path: Path) -> int:
    try:
        if path.stat().st_size > MAX_TEXT_FILE_BYTES:
            return 0
        with path.open("rb") as fh:
            data = fh.read()
        if b"\x00" in data[:1024]:
            return 0
        return data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
    except OSError:
        return 0


def _is_test_file(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    parts = lower.split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "e2e", "spec", "specs"} for seg in parts[:-1]):
        return name.endswith((".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java"))
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith((".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.js", "_test.go"))
    )


def _is_doc_file(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    name = lower.split("/")[-1]
    return (
        lower.endswith((".md", ".rst", ".adoc"))
        or "docs/" in lower
        or name.startswith(("readme", "architecture", "design", "adr"))
    )


def _is_entry_point(rel_posix: str) -> bool:
    name = rel_posix.lower().split("/")[-1]
    return name in {
        "main.py",
        "app.py",
        "wsgi.py",
        "asgi.py",
        "manage.py",
        "cli.py",
        "server.py",
        "index.ts",
        "index.js",
        "server.ts",
        "server.js",
        "main.go",
        "main.rs",
    }


class ProjectDiscoveryEngine:
    """Scans a project workspace and produces a structured ProjectStructureReport."""

    def scan_workspace(self, workspace: ProjectWorkspace) -> ProjectStructureReport:
        root = workspace.root_path
        has_git_repo = (root / ".git").exists()

        rel_files: list[str] = []
        total_dirs = 0
        skipped_files = 0
        lang_file_counts: Counter[str] = Counter()
        lang_line_counts: Counter[str] = Counter()
        dir_file_counts: Counter[str] = Counter()
        total_lines = 0
        warnings: list[str] = []

        for current_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            total_dirs += len(dirs)
            curr_path = Path(current_root)
            for filename in sorted(files):
                full_path = curr_path / filename
                rel_posix = full_path.relative_to(root).as_posix()
                rel_files.append(rel_posix)

                top_bucket = rel_posix.split("/")[0] if "/" in rel_posix else "."
                dir_file_counts[top_bucket] += 1

                if full_path.suffix.lower() in BINARY_EXTENSIONS:
                    skipped_files += 1
                    continue

                lines = _count_lines(full_path)
                total_lines += lines
                lang = detect_language(full_path)
                if lang:
                    lang_file_counts[lang] += 1
                    lang_line_counts[lang] += lines

        # Language statistics
        total_lang_lines = sum(lang_line_counts.values())
        languages: list[LanguageStat] = []
        for lang, fcount in lang_file_counts.most_common():
            lcount = lang_line_counts[lang]
            pct = (
                round((lcount / total_lang_lines) * 100.0, 2)
                if total_lang_lines > 0
                else round((fcount / max(len(rel_files), 1)) * 100.0, 2)
            )
            languages.append(
                LanguageStat(
                    language=lang,
                    file_count=fcount,
                    line_count=lcount,
                    percentage=pct,
                )
            )
        languages.sort(key=lambda s: (-s.line_count, -s.file_count, s.language))

        primary_language: str | None = None
        for stat in languages:
            if stat.language in CODE_LANGUAGES:
                primary_language = stat.language
                break
        if primary_language is None and languages:
            primary_language = languages[0].language

        dependencies = collect_dependencies(root, rel_files)
        frameworks, infra_artifacts = detect_frameworks_and_infra(
            root, rel_files, dependencies
        )

        test_files = [f for f in rel_files if _is_test_file(f)]
        doc_files = [f for f in rel_files if _is_doc_file(f)]
        entry_points = [f for f in rel_files if _is_entry_point(f)]
        top_level_dirs = sorted(
            p.name for p in root.iterdir() if p.is_dir() and p.name not in IGNORED_DIRS
        )

        categories = {fw.category for fw in frameworks}
        infra_kinds = {art.kind for art in infra_artifacts}
        has_frontend_files = any(
            f.lower().endswith((".tsx", ".jsx", ".vue", ".svelte"))
            for f in rel_files
        ) or ("HTML" in lang_file_counts and "CSS" in lang_file_counts)

        has_frontend = "frontend" in categories or has_frontend_files
        has_backend_api = "backend" in categories or "openapi_spec" in infra_kinds
        has_database = (
            "database" in categories
            or "database_migration" in infra_kinds
            or "SQL" in lang_file_counts
        )
        has_auth = "auth" in categories or any(
            "auth" in f.lower() or "security" in f.lower() or "rbac" in f.lower()
            for f in rel_files
            if not _is_test_file(f)
        )
        has_cache_or_cdn = "cache" in categories or any(
            tok in f.lower()
            for f in rel_files
            for tok in ("redis", "cache", "cloudfront", "cdn", "nginx.conf")
        )
        has_containers_or_iac = bool(
            infra_kinds & {"dockerfile", "docker_compose", "terraform", "kubernetes"}
        )
        has_cicd = "cicd" in categories or bool(
            infra_kinds & {"github_actions", "gitlab_ci"}
        )
        has_observability_config = "observability" in categories or (
            "monitoring_config" in infra_kinds
        )
        has_tests = bool(test_files) or "testing" in categories

        if not rel_files:
            warnings.append("Project directory contains no scannable files.")
        if not dependencies:
            warnings.append(
                "No recognized dependency manifest found (pyproject.toml, requirements.txt, package.json, go.mod, Cargo.toml)."
            )

        profile = ProjectProfile(
            project_name=workspace.project_name,
            source_type=workspace.source_type,
            source_location=workspace.source_location,
            resolved_root=str(root),
            total_files=len(rel_files),
            total_directories=total_dirs,
            total_lines=total_lines,
            skipped_files=skipped_files,
            languages=languages,
            primary_language=primary_language,
            frameworks=frameworks,
            dependencies=dependencies,
            infra_artifacts=infra_artifacts,
            has_frontend=has_frontend,
            has_backend_api=has_backend_api,
            has_database=has_database,
            has_auth=has_auth,
            has_cache_or_cdn=has_cache_or_cdn,
            has_containers_or_iac=has_containers_or_iac,
            has_cicd=has_cicd,
            has_git_repo=has_git_repo,
            has_tests=has_tests,
            has_docs=bool(doc_files),
            has_observability_config=has_observability_config,
            doc_files=doc_files,
            test_files=test_files,
            entry_points=entry_points,
            top_level_directories=top_level_dirs,
        )

        notable_files = sorted(
            set(
                entry_points
                + doc_files[:10]
                + [a.path for a in infra_artifacts]
                + [d.source_file for d in dependencies]
            )
        )

        return ProjectStructureReport(
            profile=profile,
            directory_summary=dict(sorted(dir_file_counts.items())),
            notable_files=notable_files,
            warnings=warnings,
        )


def discover_project(target: str | Path) -> ProjectStructureReport:
    """Convenience entry point to scan a local directory, ZIP file, or Git URL."""
    engine = ProjectDiscoveryEngine()
    with open_project_source(target) as workspace:
        return engine.scan_workspace(workspace)
