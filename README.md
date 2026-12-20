# OnTrack AI™ — 14-Layer Software Engineering Audit & Production Readiness Platform

**One platform. Fourteen engineering layers.**

OnTrack AI inspects and tests software projects across all 14 engineering layers — from System Design and Architecture to Security, Observability, Testing, and Production Scaling — reporting **what was actually verified with evidence**, rather than claiming everything passed simply because source code looks clean.

## Core Design Principles

1. **Honest 6-State Layer Verdicts**: Every layer receives `PASS`, `FAIL`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, or `INCONCLUSIVE` with explicit reasons and lists of verified vs. unverified verification modes.
2. **Evidence Separated from AI Interpretation**: Deterministic tool outputs (`EvidenceRecord` with SHA-256 digests, file/line references, and raw outputs) are stored in a dedicated `evidence_store`, strictly separated from optional `AIInterpretation` objects.
3. **No Single Numerical Release Score**: Production readiness (`READY`, `CONDITIONAL`, `NEEDS_VERIFICATION`, `BLOCKED`) is determined by structured release gates and blockers — a fast frontend never masks a critical authentication vulnerability.
4. **Self-Testing Benchmark Harness**: Built-in deliberately flawed sample applications (`benchmarks/vulnerable_shop/`) measure recall, precision, severity accuracy, and determinism across repeated runs.

## Current Status — Phases 1, 2 & 3 Implemented

- **Phase 1 — Discovery & 14-Layer Foundation**:
  - 14-Layer Domain Model & 13-Agent Registry (`src/ontrack/domain/`)
  - Project Discovery & Understanding Engine (`src/ontrack/discovery/`): Local directory, `.zip` archive (with zip-slip protection), and Git URL ingestion; language stats; framework/stack detection; dependency parsing (`pyproject.toml`, `requirements*.txt`, `package.json`, `go.mod`, `Cargo.toml`, `Dockerfile`); infrastructure artifact discovery.
  - Central Orchestrator & Execution Planner (`src/ontrack/orchestrator/`): Tailors the 14-layer plan to each project and runs deterministic Phase 1 baseline checks.
  - Rich CLI, Report Exporters, and Benchmark Harness (`src/ontrack/cli.py`, `benchmarks/vulnerable_shop/`).
- **Phase 2 — Secure Execution Engine** (`src/ontrack/sandbox/`):
  - Hardened Docker Sandbox (`DockerSandboxBackend`), resource limits (`ResourceLimits`), wall-clock timeouts with forced container removal, controlled networking (`none`, `isolated_internal`, `controlled_bridge`), and SHA-256 `ArtifactStore`.
- **Phase 3 — Functional Testing** (`src/ontrack/testing/`):
  - **Unit, Integration, Coverage, Flakiness & Regression** (`runner.py`): pytest JUnit XML parsing, test pyramid categorization, Cobertura XML + stdlib `trace` line coverage, repeated-run flakiness detection, and baseline regression diffing (`ontrack test suite`, `ontrack test regression`).
  - **API Discovery & Contract Testing** (`api_engine.py`): OpenAPI endpoint discovery, automated happy-path / unauthorized-access / invalid-payload / boundary test generation, JSON Schema validation, and in-process ASGI or live HTTPX execution (`ontrack test api`).
  - **Frontend UI, Validation & E2E** (`frontend_engine.py`): Static HTML/JSX/TSX form validation & accessibility inspection plus Playwright multi-viewport browser E2E checks (`ontrack test frontend`).
  - Full integration into `ontrack audit --functional`.

## Quickstart

```powershell
$env:PYTHONPATH = "src"

# View all 14 engineering layers and assigned agents
python -m ontrack.cli layers

# Phase 1: Discovery & 14-layer planning
python -m ontrack.cli discover benchmarks/vulnerable_shop
python -m ontrack.cli plan benchmarks/vulnerable_shop --sandbox --functional

# Phase 2: Docker sandbox preflight & isolated execution
python -m ontrack.cli sandbox check
python -m ontrack.cli sandbox run . --cmd "python -m pytest -q" --network none --memory-mb 512 --timeout 60

# Phase 3: Functional testing (unit/integration/coverage, regression, API, frontend)
python -m ontrack.cli test suite . --coverage --save-baseline .ontrack-reports/baseline.json
python -m ontrack.cli test regression .ontrack-reports/baseline.json .
python -m ontrack.cli test api benchmarks/vulnerable_shop
python -m ontrack.cli test frontend <frontend_project_path>

# Unified 14-layer audit (enable --functional and/or --sandbox)
python -m ontrack.cli audit benchmarks/vulnerable_shop --functional --json .ontrack-reports/report.json --markdown .ontrack-reports/report.md

# Self-evaluation benchmark & test suite
python -m ontrack.cli benchmark benchmarks/vulnerable_shop
pytest
```

## 12-Phase Roadmap

- [x] **Phase 1** — Project discovery, 14-layer domain model, central orchestrator, baseline static checks, benchmark harness, CLI
- [x] **Phase 2** — Secure Docker execution sandbox (resource limits, timeouts, controlled networking, artifact collection)
- [x] **Phase 3** — Functional testing (unit/integration/coverage, flakiness & regression diffing, OpenAPI/ASGI/HTTPX API testing, Frontend static & Playwright E2E)
- [ ] **Phase 4** — Security & Auth (Semgrep, Bandit, Gitleaks, Trivy, OWASP ZAP, dynamic authz tests)
- [ ] **Phase 5** — Database & Architecture (EXPLAIN ANALYZE, schema/index inspection, design consistency)
- [ ] **Phase 6** — Performance & Scaling (k6/Locust load/stress/spike/soak, Redis/CDN isolation)
- [ ] **Phase 7** — Infrastructure & DevOps (Checkov, Terraform/K8s audits, deployment & rollback simulation)
- [ ] **Phase 8** — Observability (structured logging runtime checks, Prometheus/Alertmanager simulation, OpenTelemetry)
- [ ] **Phase 9** — AI multi-agent orchestration (LangGraph workflows, Review Agent, hallucination checks)
- [ ] **Phase 10** — Remediation engine (AI patches, human approval, regression & security re-verification)
- [ ] **Phase 11** — Web dashboard (Next.js + FastAPI + PostgreSQL + Redis/Celery)
- [ ] **Phase 12** — Production integrations (GitHub, cloud read-only integrations, CI/CD, scheduled scans)
