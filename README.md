# OnTrack AI™ — 14-Layer Software Engineering Audit & Production Readiness Platform

**One platform. Fourteen engineering layers.**

OnTrack AI inspects and tests software projects across all 14 engineering layers — from System Design and Architecture to Security, Observability, Testing, and Production Scaling — reporting **what was actually verified with evidence**, rather than claiming everything passed simply because source code looks clean.

## Core Design Principles

1. **Honest 6-State Layer Verdicts**: Every layer receives `PASS`, `FAIL`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, or `INCONCLUSIVE` with explicit reasons and lists of verified vs. unverified verification modes.
2. **Evidence Separated from AI Interpretation**: Deterministic tool outputs (`EvidenceRecord` with SHA-256 digests, file/line references, and raw outputs) are stored in a dedicated `evidence_store`, strictly separated from optional `AIInterpretation` objects.
3. **No Single Numerical Release Score**: Production readiness (`READY`, `CONDITIONAL`, `NEEDS_VERIFICATION`, `BLOCKED`) is determined by structured release gates and blockers — a fast frontend never masks a critical authentication vulnerability.
4. **Self-Testing Benchmark Harness**: Built-in deliberately flawed sample applications (`benchmarks/vulnerable_shop/`) measure recall, precision, severity accuracy, and determinism across repeated runs.

## Current Status — All 12 Roadmap Phases Implemented (14 Engineering Layers · 13 Specialized Agents)

- **Phase 1 — Discovery & 14-Layer Foundation** (`src/ontrack/domain/`, `discovery/`, `orchestrator/`): 14 engineering layers, 13 specialized agent roles, multi-source ingestion (local, `.zip`, Git), language/framework/dependency discovery, baseline static checks, and self-testing benchmark (`benchmarks/vulnerable_shop/`).
- **Phase 2 — Secure Execution Engine** (`src/ontrack/sandbox/`): Hardened Docker sandbox (`--cap-drop=ALL`, `--read-only`, `--network=none` / `--internal` bridge, CPU/memory/PID limits, forced timeout kill, SHA-256 `ArtifactStore`).
- **Phase 3 — Functional Testing** (`src/ontrack/testing/`): Unit/integration/e2e pytest runner with JUnit XML, Cobertura + stdlib coverage, flakiness detection, baseline regression diffing, OpenAPI/ASGI/HTTPX API testing, and Frontend static + Playwright E2E auditing.
- **Phase 4 — Security & Authentication** (`src/ontrack/security/`): AST SAST, Shannon-entropy secret scanner, offline CVE + pip-audit/trivy dependency auditor, Container/K8s/Terraform/.env config auditor, DAST scanner, and JWT/RBAC/IDOR dynamic test engine.
- **Phase 5 — Database & Architecture** (`src/ontrack/architecture/`, `src/ontrack/database/`): System design requirements consistency, NetworkX dependency graph & Ca/Ce coupling + Mermaid export, SQLAlchemy/SQL schema & index audits, N+1 detection, SQLite `EXPLAIN QUERY PLAN` benchmarks, and backup/restore roundtrip simulation.
- **Phase 6 — Performance & Scaling** (`src/ontrack/performance/`): Caching/CDN TTL & cross-user isolation probes, concurrent Baseline/Load/Stress/Spike/Soak benchmarking with p50/p95/p99 & `tracemalloc` telemetry, and async blocking-I/O / DB pool / scaling checks.
- **Phase 7 — Infrastructure & DevOps** (`src/ontrack/devops/`): Hosting/IaC/env-var/K8s/Terraform audits, rollback & restart simulation, read-only cloud & GitHub branch-protection governance, CI/CD security & Git history secret checks.
- **Phase 8 — Observability** (`src/ontrack/observability/`): Error/log PII & correlation analysis, runtime 5xx log capture, Prometheus `/metrics` & golden-signal alert simulation, OpenTelemetry tracing, and alert delivery verification.
- **Phase 9 — AI Multi-Agent Orchestration** (`src/ontrack/agents/`):
  - **13 Specialized Agents** (`specialists.py`): 11 domain-specialist agents + `ReviewAgent` (SHA-256 evidence verification) + `RemediationAgent` (prioritized human-gated fix proposals) + dynamic `ToolSelector`.
  - **LangGraph `StateGraph` Workflow** (`workflow.py`): `discover -> select_tools -> execute_tools -> run_domain_agents -> review_findings -> evaluate_hallucinations -> propose_remediations`, with Mermaid workflow export.
  - **Structured LLM Client & Hallucination Evaluator** (`llm.py`, `evaluator.py`): Pydantic-enforced `StructuredAgentExplanation` (offline `DeterministicEvidenceReasoner` + `OpenAICompatibleLLMClient`) audited against 5 grounding rules (`HALLUC-001`..`HALLUC-005`: phantom evidence IDs, phantom files, false PASS contradictions, unverified-mode inflation, unbacked confidence).
- **Phase 10 — Remediation Engine** (`src/ontrack/remediation/`):
  - **Unified-Diff Patch Generator** (`patcher.py`): Synthesizes syntax-safe unified diffs with before/after SHA-256 checksums across 15+ rule families (hardcoded secrets, SQL injection, weak password hashes, unverified JWTs, wildcard CORS, unsafe YAML, disabled TLS verification, Dockerfile root/HEALTHCHECK/`:latest`, Compose resource limits, CI/CD test gates, swallowed exceptions, missing DB indexes, unbounded Redis caches).
  - **Human Approval Gate & Safe Rollback Engine** (`engine.py`): Strict dry-run preview by default (`ontrack remediate plan`); explicit human approval via `--interactive` per-diff confirmation, `--approve <rule/finding>`, or `--approve-all`; automatic file snapshotting, `py_compile` syntax validation, QA regression suite diffing (`REGRESSION_ROLLED_BACK`), Security/Layer re-verification (`FIX_INCOMPLETE`), and measured `patch_success_rate_pct`.
- **Phase 11 — Web Dashboard & Platform API** (`src/ontrack/web/`, `web/`, `Dockerfile.api`, `docker-compose.platform.yml`):
  - **FastAPI Backend & Auth/RBAC** (`app.py`, `auth.py`, `database.py`, `storage.py`, `tasks.py`): SQLAlchemy 2.0 relational schema (PostgreSQL + SQLite) keeping deterministic `evidence_records` (SHA-256 digests) strictly separated from `ai_interpretations`, PBKDF2-HMAC-SHA256 password hashing, HS256 JWT access/refresh rotation with persistent revocation, RBAC (`admin`/`member`/`viewer`), object-level IDOR protection, scan diffing, Prometheus `/metrics`, Celery + Redis background scan workers, and a built-in zero-Node interactive dashboard at `/`.
  - **Next.js + TypeScript Frontend** (`web/`): App Router + Tailwind UI featuring the 14-layer 6-state matrix (`LayerMatrix`), split Deterministic Evidence vs AI Interpretations explorer (`FindingsInspector`), scan history & release verdict banner, and human-approved unified-diff remediation panel (`RemediationReviewPanel`), packaged with multi-service `docker-compose.platform.yml` (`pgvector/pgvector:pg16`, Redis, FastAPI, Celery worker, Next.js).
- **Phase 12 — Production Integrations** (`src/ontrack/integrations/`, `.github/workflows/ci.yml`):
  - **GitHub Integration** (`github.py`): Constant-time HMAC-SHA256 webhook verification (`POST /api/v1/webhooks/github`), read-only branch-protection & production-approval fetcher, structured 14-layer PR Markdown reviews, and honest Commit Status publishing.
  - **Read-Only Cloud Connectors** (`cloud.py`): Strictly read-only AWS, GCP, Azure, and exported-snapshot normalizers feeding directly into Layer 7 `CloudSnapshot` audits without ever claiming remote cloud verification when disconnected.
  - **CI/CD Release Gate & SARIF 2.1.0** (`cicd.py`): Non-numeric CI gate (`ontrack integrate gate`, exit code `0` vs `2`), SARIF 2.1.0 exporter for GitHub/GitLab Code Scanning, and hardened GitHub/GitLab/generic pipeline template generators.
  - **Scheduled Scans, Notifications & Multi-Project Fleet** (`scheduler.py`, `notifications.py`, `fleet.py`): Dependency-free 5-field UTC cron engine + Celery Beat periodic schedule, Slack/Teams/HMAC-Webhook/SMTP alert dispatcher with conditional routing (`always`, `blocked_only`, `verdict_changed`, `critical_or_high`), and org-wide multi-project fleet readiness heatmaps (`ontrack integrate fleet`, `GET /api/v1/fleet/overview`).
- **Editor Extension, Antigravity Plugin, LSP/MCP & Configurable Layer Parameters** (`src/ontrack/domain/parameters.py`, `src/ontrack/lsp/`, `src/ontrack/mcp/`, `extensions/vscode/`, `plugins/ontrack-ai/`):
  - **Auto-Detect vs Manual Layer Selection & Adjustable Per-Layer Parameters**: Automatically detect which of the 14 layers exist (`ontrack detect`, `GET /api/v1/projects/{id}/detect-layers`), or manually choose layers and inspect/adjust every testing parameter (`ontrack params`, `--layer`, `--param layer.key=value`, Web Dashboard `LayerConfigPanel`, and VS Code Sidebar).
  - **Universal LSP & MCP Servers**: Dependency-free JSON-RPC 2.0 Language Server (`ontrack lsp` — inline squiggles + Phase 10 Quick Fix diffs) and MCP Server (`ontrack mcp serve` — 7 structured tools).
  - **VS Code / Cursor / Windsurf Extension & Antigravity Plugin**: Ready-to-package IDE extension (`extensions/vscode/`) with interactive 14-layer parameter sidebar + Antigravity/MCP editor plugin bundle (`plugins/ontrack-ai/`).

## Quickstart

```powershell
$env:PYTHONPATH = "src"

# Phase 1: Discovery & 14-layer planning
python -m ontrack.cli layers
python -m ontrack.cli discover benchmarks/vulnerable_shop
python -m ontrack.cli plan benchmarks/vulnerable_shop --sandbox --functional --security --arch-db --performance --devops --observability

# Phase 2: Docker sandbox preflight & isolated execution
python -m ontrack.cli sandbox check
python -m ontrack.cli sandbox run . --cmd "python -m pytest -q" --network none --memory-mb 512 --timeout 60

# Phase 3: Functional testing (unit/integration/coverage, regression, API, frontend)
python -m ontrack.cli test suite . --coverage --save-baseline .ontrack-reports/baseline.json
python -m ontrack.cli test regression .ontrack-reports/baseline.json .
python -m ontrack.cli test api benchmarks/vulnerable_shop
python -m ontrack.cli test frontend <frontend_project_path>

# Phase 4: Security & Authentication (SAST/secrets/CVEs/IaC, DAST, Auth/RBAC/IDOR)
python -m ontrack.cli security scan benchmarks/vulnerable_shop
python -m ontrack.cli security dast benchmarks/vulnerable_shop
python -m ontrack.cli security auth benchmarks/vulnerable_shop

# Phase 5: Architecture, Design Consistency & Database EXPLAIN/Backup Audits
python -m ontrack.cli arch analyze benchmarks/vulnerable_shop --mermaid-out .ontrack-reports/arch.mmd
python -m ontrack.cli arch design benchmarks/vulnerable_shop
python -m ontrack.cli db audit benchmarks/vulnerable_shop

# Phase 6: Performance, Caching/CDN Isolation & Load/Stress/Spike/Soak Scaling
python -m ontrack.cli perf cache benchmarks/vulnerable_shop
python -m ontrack.cli perf load benchmarks/vulnerable_shop --endpoint /health --concurrency 4 --requests 20

# Phase 7: Hosting/IaC/Rollback/Cloud & CI/CD Governance Audits
python -m ontrack.cli infra hosting benchmarks/vulnerable_shop
python -m ontrack.cli infra cicd benchmarks/vulnerable_shop

# Phase 8: Observability (Error Tracking/Logs, Metrics, Alert Simulation & Tracing)
python -m ontrack.cli obs logs benchmarks/vulnerable_shop
python -m ontrack.cli obs monitoring benchmarks/vulnerable_shop

# Phase 9: AI Multi-Agent LangGraph Orchestration (13 agents + hallucination eval)
python -m ontrack.cli agents list
python -m ontrack.cli agents run benchmarks/vulnerable_shop --all-phases --json .ontrack-reports/agents.json --mermaid-out .ontrack-reports/workflow.mmd

# Phase 10: Remediation Engine (dry-run preview, interactive approval, regression rollback & re-verification)
python -m ontrack.cli remediate plan benchmarks/vulnerable_shop --show-diffs
python -m ontrack.cli remediate apply <writable_project_path> --interactive
python -m ontrack.cli remediate apply <writable_project_path> --approve SEC-004 --approve INFRA-001 --json .ontrack-reports/remediation.json

# Phase 11: Web Dashboard & FastAPI Platform Backend
python -m ontrack.cli web init-db
python -m ontrack.cli web reset-db --yes   # Wipe all local accounts, projects, scans & artifacts
python -m ontrack.cli web serve --host 127.0.0.1 --port 8000
# Optional environment variables for Google Sign-In, GitHub OAuth & SMTP Password Reset:
#   ONTRACK_GOOGLE_CLIENT_ID / ONTRACK_GOOGLE_CLIENT_SECRET
#   ONTRACK_GITHUB_CLIENT_ID / ONTRACK_GITHUB_CLIENT_SECRET
#   ONTRACK_SMTP_HOST / ONTRACK_SMTP_PORT / ONTRACK_SMTP_USERNAME / ONTRACK_SMTP_PASSWORD
# Built-in console features: single-view Sign In (corner Create Account link), Forgot/Reset Password,
# Light/Dark theme toggle, direct GitHub account connect & repo picker, and Plugins & Extensions Hub
# (/api/v1/extensions/catalog + downloadable plugin/extension zips & mcp_config.json).
# Optional full PostgreSQL (pgvector) + Redis + Celery + Next.js stack:
# docker compose -f docker-compose.platform.yml up --build

# Phase 12: Production Integrations (CI/CD SARIF Gate, Cloud Read-Only, Cron Schedules & Fleet)
python -m ontrack.cli integrate gate benchmarks/vulnerable_shop --sarif-out .ontrack-reports/results.sarif --pr-comment-out .ontrack-reports/pr.md
python -m ontrack.cli integrate ci-template github --out .github/workflows/ontrack-audit.yml
python -m ontrack.cli integrate cloud-inspect aws --input <aws_inventory.json> --out .ontrack-reports/cloud.json
python -m ontrack.cli integrate schedule-eval "0 6 * * 1"
python -m ontrack.cli integrate fleet <fleet.yaml> --json .ontrack-reports/fleet.json

# Layer Auto-Detection, Manual Selection, Adjustable Testing Parameters & Editor Servers
python -m ontrack.cli detect benchmarks/vulnerable_shop
python -m ontrack.cli params
python -m ontrack.cli audit benchmarks/vulnerable_shop --layer security --layer hosting_cloud --param hosting_cloud.require_healthcheck=false
python -m ontrack.cli lsp          # Universal Language Server (VS Code, Cursor, Neovim, Zed, JetBrains)
python -m ontrack.cli mcp serve    # Model Context Protocol Server (Antigravity, Cursor, Claude Code)

# Unified 14-layer audit across all verification engines
python -m ontrack.cli audit benchmarks/vulnerable_shop --functional --security --arch-db --performance --devops --observability --json .ontrack-reports/report.json --markdown .ontrack-reports/report.md --prompt-out .ontrack-reports/fix-prompt.txt

# Generate a standalone plain-text (.txt) 14-layer diagnosis & AI agent fix prompt
python -m ontrack.cli prompt benchmarks/vulnerable_shop --out .ontrack-reports/fix-prompt.txt

# Self-evaluation benchmark & test suite
python -m ontrack.cli benchmark benchmarks/vulnerable_shop
pytest
```

## 12-Phase Roadmap

- [x] **Phase 1** — Project discovery, 14-layer domain model, central orchestrator, baseline static checks, benchmark harness, CLI
- [x] **Phase 2** — Secure Docker execution sandbox (resource limits, timeouts, controlled networking, artifact collection)
- [x] **Phase 3** — Functional testing (unit/integration/coverage, flakiness & regression diffing, OpenAPI/ASGI/HTTPX API testing, Frontend static & Playwright E2E)
- [x] **Phase 4** — Security & Auth (AST SAST, entropy secrets, dependency CVEs, Container/K8s/Terraform config audits, DAST, JWT/RBAC/IDOR testing)
- [x] **Phase 5** — Database & Architecture (ORM/SQL schema & index audits, N+1 detection, SQLite EXPLAIN benchmarks, backup/restore simulation, Ca/Ce coupling & Mermaid graphs, design consistency)
- [x] **Phase 6** — Performance & Scaling (load/stress/spike/soak benchmarking with p50/p95/p99 & memory telemetry, Redis/HTTP cache isolation & CDN compression, bottleneck detection)
- [x] **Phase 7** — Infrastructure & DevOps (Docker/IaC/env-var/K8s/Terraform audits, restart & rollback simulation, read-only cloud & GitHub branch-protection governance, CI/CD security & Git history)
- [x] **Phase 8** — Observability (error/log PII & correlation analysis, runtime 5xx log capture, Prometheus `/metrics` & golden-signal alert simulation, OpenTelemetry tracing, alert delivery verification)
- [x] **Phase 9** — AI multi-agent orchestration (13 specialized agents, LangGraph StateGraph workflow, structured LLM outputs, dynamic tool selection, Review Agent, 5-rule hallucination & grounding evaluator)
- [x] **Phase 10** — Remediation engine (unified-diff patches, human approval gates, QA regression testing with auto-rollback, Security/Layer re-verification, patch success rate measurement)
- [x] **Phase 11** — Web dashboard (FastAPI REST API + JWT/RBAC/IDOR + SQLAlchemy PostgreSQL/SQLite evidence-separated schema + Celery/Redis workers + Next.js/TypeScript interactive UI + Docker Compose stack)
- [x] **Phase 12** — Production integrations (GitHub HMAC webhooks/PR comments/commit statuses, read-only AWS/GCP/Azure cloud connectors, CI/CD SARIF 2.1.0 release gates & templates, UTC cron scheduled scans + Celery Beat, Slack/Teams/Webhook/SMTP notifications, multi-project fleet heatmaps)
