"""Framework, stack, database, auth, cache, observability, and infrastructure detection."""

from __future__ import annotations

from pathlib import Path

from ontrack.domain.discovery import (
    DependencyInfo,
    FrameworkDetection,
    InfraArtifact,
)

# Dependency package name -> (Display Name, category)
_DEPENDENCY_SIGNALS: dict[str, tuple[str, str]] = {
    # Backend web/API frameworks
    "fastapi": ("FastAPI", "backend"),
    "django": ("Django", "backend"),
    "flask": ("Flask", "backend"),
    "starlette": ("Starlette", "backend"),
    "tornado": ("Tornado", "backend"),
    "aiohttp": ("aiohttp", "backend"),
    "litestar": ("Litestar", "backend"),
    "express": ("Express.js", "backend"),
    "fastify": ("Fastify", "backend"),
    "@nestjs/core": ("NestJS", "backend"),
    "koa": ("Koa", "backend"),
    "gin-gonic/gin": ("Gin", "backend"),
    "github.com/gin-gonic/gin": ("Gin", "backend"),
    "github.com/labstack/echo": ("Echo", "backend"),
    "actix-web": ("Actix Web", "backend"),
    "axum": ("Axum", "backend"),
    # Frontend frameworks
    "react": ("React", "frontend"),
    "react-dom": ("React", "frontend"),
    "next": ("Next.js", "frontend"),
    "vue": ("Vue.js", "frontend"),
    "nuxt": ("Nuxt", "frontend"),
    "svelte": ("Svelte", "frontend"),
    "@angular/core": ("Angular", "frontend"),
    "vite": ("Vite", "frontend"),
    "tailwindcss": ("Tailwind CSS", "frontend"),
    # Databases & ORMs
    "sqlalchemy": ("SQLAlchemy", "database"),
    "alembic": ("Alembic", "database"),
    "psycopg": ("PostgreSQL (psycopg)", "database"),
    "psycopg2": ("PostgreSQL (psycopg2)", "database"),
    "psycopg2-binary": ("PostgreSQL (psycopg2)", "database"),
    "asyncpg": ("PostgreSQL (asyncpg)", "database"),
    "pymongo": ("MongoDB", "database"),
    "motor": ("MongoDB (Motor)", "database"),
    "prisma": ("Prisma", "database"),
    "@prisma/client": ("Prisma", "database"),
    "typeorm": ("TypeORM", "database"),
    "sequelize": ("Sequelize", "database"),
    "drizzle-orm": ("Drizzle ORM", "database"),
    "mongoose": ("Mongoose", "database"),
    "sqlmodel": ("SQLModel", "database"),
    "tortoise-orm": ("Tortoise ORM", "database"),
    # Caching & queues
    "redis": ("Redis", "cache"),
    "ioredis": ("Redis (ioredis)", "cache"),
    "aioredis": ("Redis", "cache"),
    "celery": ("Celery", "cache"),
    "bullmq": ("BullMQ", "cache"),
    "memcached": ("Memcached", "cache"),
    "pymemcache": ("Memcached", "cache"),
    # Auth & Identity
    "pyjwt": ("JWT (PyJWT)", "auth"),
    "python-jose": ("JWT (python-jose)", "auth"),
    "passlib": ("Passlib", "auth"),
    "bcrypt": ("bcrypt", "auth"),
    "argon2-cffi": ("Argon2", "auth"),
    "authlib": ("Authlib", "auth"),
    "next-auth": ("NextAuth.js", "auth"),
    "passport": ("Passport.js", "auth"),
    "jsonwebtoken": ("jsonwebtoken", "auth"),
    "fastapi-users": ("FastAPI Users", "auth"),
    # Testing frameworks
    "pytest": ("pytest", "testing"),
    "pytest-cov": ("pytest-cov", "testing"),
    "hypothesis": ("Hypothesis", "testing"),
    "schemathesis": ("Schemathesis", "testing"),
    "playwright": ("Playwright", "testing"),
    "@playwright/test": ("Playwright", "testing"),
    "jest": ("Jest", "testing"),
    "vitest": ("Vitest", "testing"),
    "cypress": ("Cypress", "testing"),
    "locust": ("Locust", "testing"),
    # Observability
    "structlog": ("structlog", "observability"),
    "sentry-sdk": ("Sentry", "observability"),
    "@sentry/node": ("Sentry", "observability"),
    "@sentry/nextjs": ("Sentry", "observability"),
    "prometheus-client": ("Prometheus Client", "observability"),
    "opentelemetry-api": ("OpenTelemetry", "observability"),
    "opentelemetry-sdk": ("OpenTelemetry", "observability"),
    "loguru": ("Loguru", "observability"),
    "winston": ("Winston", "observability"),
    "pino": ("Pino", "observability"),
    # CLI / Core
    "typer": ("Typer", "cli"),
    "click": ("Click", "cli"),
    "pydantic": ("Pydantic", "library"),
}


def detect_frameworks_and_infra(
    root: Path,
    rel_files: list[str],
    dependencies: list[DependencyInfo],
) -> tuple[list[FrameworkDetection], list[InfraArtifact]]:
    """Detect frameworks, capabilities, and infrastructure artifacts from files and dependencies."""
    detected: dict[tuple[str, str], FrameworkDetection] = {}
    infra: list[InfraArtifact] = []

    def add_detection(
        name: str,
        category: str,
        evidence_file: str,
        signal: str,
        confidence: str = "high",
    ) -> None:
        key = (name, category)
        if key not in detected:
            detected[key] = FrameworkDetection(
                name=name,
                category=category,
                confidence=confidence,
                evidence_files=[evidence_file],
                evidence_signals=[signal],
            )
        else:
            item = detected[key]
            if evidence_file not in item.evidence_files:
                item.evidence_files.append(evidence_file)
            if signal not in item.evidence_signals:
                item.evidence_signals.append(signal)

    # 1. Dependency-based detection
    for dep in dependencies:
        dep_key = dep.name.lower()
        if dep_key in _DEPENDENCY_SIGNALS:
            display, category = _DEPENDENCY_SIGNALS[dep_key]
            add_detection(
                display,
                category,
                dep.source_file,
                f"dependency:{dep.name} ({dep.version_spec})",
            )

    # 2. File-based detection & infrastructure artifacts
    for rel in rel_files:
        norm = rel.replace("\\", "/")
        lower = norm.lower()
        name = Path(norm).name.lower()

        if name == "dockerfile" or name.startswith("dockerfile."):
            infra.append(
                InfraArtifact(
                    kind="dockerfile",
                    path=norm,
                    summary="Container build definition",
                )
            )
            add_detection("Docker", "infra", norm, f"file:{name}")

        elif name in {
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
        }:
            infra.append(
                InfraArtifact(
                    kind="docker_compose",
                    path=norm,
                    summary="Multi-container Compose definition",
                )
            )
            add_detection("Docker Compose", "infra", norm, f"file:{name}")

        elif lower.startswith(".github/workflows/") and lower.endswith((".yml", ".yaml")):
            infra.append(
                InfraArtifact(
                    kind="github_actions",
                    path=norm,
                    summary="GitHub Actions CI/CD workflow",
                )
            )
            add_detection("GitHub Actions", "cicd", norm, f"workflow:{norm}")

        elif name == ".gitlab-ci.yml":
            infra.append(
                InfraArtifact(
                    kind="gitlab_ci",
                    path=norm,
                    summary="GitLab CI/CD pipeline",
                )
            )
            add_detection("GitLab CI", "cicd", norm, f"file:{name}")

        elif lower.endswith(".tf"):
            infra.append(
                InfraArtifact(
                    kind="terraform",
                    path=norm,
                    summary="Terraform Infrastructure as Code",
                )
            )
            add_detection("Terraform", "infra", norm, f"file:{norm}")

        elif any(
            seg in lower.split("/")
            for seg in ("k8s", "kubernetes", "helm", "manifests")
        ) and lower.endswith((".yml", ".yaml")):
            infra.append(
                InfraArtifact(
                    kind="kubernetes",
                    path=norm,
                    summary="Kubernetes / Helm manifest",
                )
            )
            add_detection("Kubernetes", "infra", norm, f"manifest:{norm}")

        elif name in {"alembic.ini"} or "/migrations/" in f"/{lower}":
            infra.append(
                InfraArtifact(
                    kind="database_migration",
                    path=norm,
                    summary="Database migration asset",
                )
            )
            add_detection("Database Migrations", "database", norm, f"file:{norm}")

        elif "prometheus" in name or "alertmanager" in name or "alerts" in name and lower.endswith((".yml", ".yaml")):
            infra.append(
                InfraArtifact(
                    kind="monitoring_config",
                    path=norm,
                    summary="Monitoring / alerting configuration",
                )
            )
            add_detection("Prometheus / Alerting", "observability", norm, f"file:{norm}")

        elif name in {".env.example", ".env.template", ".env.sample"}:
            infra.append(
                InfraArtifact(
                    kind="env_template",
                    path=norm,
                    summary="Environment variable template",
                )
            )

        elif name in {"next.config.js", "next.config.mjs", "next.config.ts"}:
            add_detection("Next.js", "frontend", norm, f"config:{name}")
        elif name in {"vite.config.js", "vite.config.ts"}:
            add_detection("Vite", "frontend", norm, f"config:{name}")
        elif name in {"openapi.json", "openapi.yaml", "openapi.yml", "swagger.yaml"}:
            infra.append(
                InfraArtifact(
                    kind="openapi_spec",
                    path=norm,
                    summary="OpenAPI specification",
                )
            )
            add_detection("OpenAPI", "backend", norm, f"spec:{name}")

    # 3. Lightweight source signal inspection for Python/JS apps without explicit manifests
    _scan_lightweight_code_signals(root, rel_files, add_detection)

    frameworks = sorted(detected.values(), key=lambda f: (f.category, f.name.lower()))
    infra_sorted = sorted(infra, key=lambda a: (a.kind, a.path))
    return frameworks, infra_sorted


def _scan_lightweight_code_signals(
    root: Path,
    rel_files: list[str],
    add_detection,
) -> None:
    """Inspect Python AST imports across a bounded set of files when manifests are incomplete."""
    import ast

    module_signals: dict[str, tuple[str, str]] = {
        "fastapi": ("FastAPI", "backend"),
        "flask": ("Flask", "backend"),
        "django": ("Django", "backend"),
        "sqlalchemy": ("SQLAlchemy", "database"),
        "sqlite3": ("SQLite", "database"),
        "redis": ("Redis", "cache"),
        "jwt": ("JWT", "auth"),
        "structlog": ("structlog", "observability"),
        "sentry_sdk": ("Sentry", "observability"),
        "prometheus_client": ("Prometheus Client", "observability"),
    }
    checked = 0
    for rel in rel_files:
        if checked >= 120:
            break
        if not rel.lower().endswith(".py"):
            continue
        path = root / rel
        try:
            if path.stat().st_size > 200_000:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError):
            continue
        checked += 1
        rel_posix = rel.replace("\\", "/")
        for node in ast.walk(tree):
            roots: list[str] = []
            if isinstance(node, ast.Import):
                roots = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots = [node.module.split(".")[0]]
            for mod_root in roots:
                if mod_root in module_signals:
                    fw_name, category = module_signals[mod_root]
                    add_detection(
                        fw_name,
                        category,
                        rel_posix,
                        f"import:{mod_root}",
                        confidence="medium",
                    )
