# OnTrack AI™ — 14-Layer Software Engineering Audit & Production Readiness Platform

**One platform. Fourteen engineering layers.**

OnTrack AI inspects and tests software projects across all 14 engineering layers — from System Design and Architecture to Security, Observability, Testing, and Production Scaling — reporting **what was actually verified with evidence**, rather than claiming everything passed simply because source code looks clean.

## Core Design Principles

1. **Honest 6-State Layer Verdicts**: Every layer receives `PASS`, `FAIL`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, or `INCONCLUSIVE` with explicit reasons and lists of verified vs. unverified verification modes.
2. **Evidence Separated from AI Interpretation**: Deterministic tool outputs (`EvidenceRecord` with SHA-256 digests, file/line references, and raw outputs) are stored in a dedicated `evidence_store`, strictly separated from optional `AIInterpretation` objects.
3. **No Single Numerical Release Score**: Production readiness (`READY`, `CONDITIONAL`, `NEEDS_VERIFICATION`, `BLOCKED`) is determined by structured release gates and blockers — a fast frontend never masks a critical authentication vulnerability.
4. **Self-Testing Benchmark Harness**: Built-in deliberately flawed sample applications (`benchmarks/vulnerable_shop/`) measure recall, precision, severity accuracy, and determinism across repeated runs.

## Current Status — Phases 1–6 Implemented

- **Phase 1 — Discovery & 14-Layer Foundation** (`src/ontrack/domain/`, `discovery/`, `orchestrator/`): 14 engineering layers, 13 specialized agent roles, multi-source ingestion (local, `.zip`, Git), language/framework/dependency discovery, baseline static checks, and self-testing benchmark (`benchmarks/vulnerable_shop/`).
- **Phase 2 — Secure Execution Engine** (`src/ontrack/sandbox/`): Hardened Docker sandbox (`--cap-drop=ALL`, `--read-only`, `--network=none` / `--internal` bridge, CPU/memory/PID limits, forced timeout kill, SHA-256 `ArtifactStore`).
- **Phase 3 — Functional Testing** (`src/ontrack/testing/`): Unit/integration/e2e pytest runner with JUnit XML, Cobertura + stdlib coverage, flakiness detection, baseline regression diffing, OpenAPI/ASGI/HTTPX API testing, and Frontend static + Playwright E2E auditing.
- **Phase 4 — Security & Authentication** (`src/ontrack/security/`): AST SAST, Shannon-entropy secret scanner, offline CVE + pip-audit/trivy dependency auditor, Container/K8s/Terraform/.env config auditor, DAST scanner, and JWT/RBAC/IDOR dynamic test engine.
- **Phase 5 — Database & Architecture** (`src/ontrack/architecture/`, `src/ontrack/database/`): System design requirements consistency, NetworkX dependency graph & Ca/Ce coupling + Mermaid export, SQLAlchemy/SQL schema & index audits, N+1 detection, SQLite `EXPLAIN QUERY PLAN` benchmarks, and backup/restore roundtrip simulation.
- **Phase 6 — Performance & Scaling** (`src/ontrack/performance/`):
  - **Caching & CDN Analysis** (`CacheCdnAnalyzer`): AST Redis/cache TTL, cross-user key isolation, invalidation & Nginx gzip checks + dynamic HTTP caching, compression, and User A vs User B private-cache leak probes.
  - **Load, Stress, Spike & Soak Engine** (`LoadTestEngine` + `ScalingConfigAnalyzer`): concurrent p50/p95/p99 latency, throughput (RPS), error spike & post-spike recovery verification, soak `tracemalloc` memory-growth & CPU telemetry, async blocking-I/O detection, DB pool sizing, and HPA/multi-worker checks.

## Quickstart

```powershell
$env:PYTHONPATH = "src"

# Phase 1: Discovery & 14-layer planning
python -m ontrack.cli layers
python -m ontrack.cli discover benchmarks/vulnerable_shop
python -m ontrack.cli plan benchmarks/vulnerable_shop --sandbox --functional --security --arch-db --performance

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

# Unified 14-layer audit (combine --functional, --security, --arch-db, --performance, --sandbox)
python -m ontrack.cli audit benchmarks/vulnerable_shop --functional --security --arch-db --performance --json .ontrack-reports/report.json --markdown .ontrack-reports/report.md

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
- [ ] **Phase 7** — Infrastructure & DevOps (Checkov, Terraform/K8s audits, deployment & rollback simulation)
- [ ] **Phase 8** — Observability (structured logging runtime checks, Prometheus/Alertmanager simulation, OpenTelemetry)
- [ ] **Phase 9** — AI multi-agent orchestration (LangGraph workflows, Review Agent, hallucination checks)
- [ ] **Phase 10** — Remediation engine (AI patches, human approval, regression & security re-verification)
- [ ] **Phase 11** — Web dashboard (Next.js + FastAPI + PostgreSQL + Redis/Celery)
- [ ] **Phase 12** — Production integrations (GitHub, cloud read-only integrations, CI/CD, scheduled scans)
