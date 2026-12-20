# OnTrack AI™ — 14-Layer Software Engineering Audit & Production Readiness Platform

**One platform. Fourteen engineering layers.**

OnTrack AI inspects and tests software projects across all 14 engineering layers — from System Design and Architecture to Security, Observability, Testing, and Production Scaling — reporting **what was actually verified with evidence**, rather than claiming everything passed simply because source code looks clean.

## Core Design Principles

1. **Honest 6-State Layer Verdicts**: Every layer receives `PASS`, `FAIL`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, or `INCONCLUSIVE` with explicit reasons and lists of verified vs. unverified verification modes.
2. **Evidence Separated from AI Interpretation**: Deterministic tool outputs (`EvidenceRecord` with SHA-256 digests, file/line references, and raw outputs) are stored in a dedicated `evidence_store`, strictly separated from optional `AIInterpretation` objects.
3. **No Single Numerical Release Score**: Production readiness (`READY`, `CONDITIONAL`, `NEEDS_VERIFICATION`, `BLOCKED`) is determined by structured release gates and blockers — a fast frontend never masks a critical authentication vulnerability.
4. **Self-Testing Benchmark Harness**: Built-in deliberately flawed sample applications (`benchmarks/vulnerable_shop/`) measure recall, precision, severity accuracy, and determinism across repeated runs.

## Current Status — Phases 1–4 Implemented

- **Phase 1 — Discovery & 14-Layer Foundation** (`src/ontrack/domain/`, `discovery/`, `orchestrator/`): 14 engineering layers, 13 specialized agent roles, multi-source ingestion (local, `.zip`, Git), language/framework/dependency discovery, baseline static checks, and self-testing benchmark (`benchmarks/vulnerable_shop/`).
- **Phase 2 — Secure Execution Engine** (`src/ontrack/sandbox/`): Hardened Docker sandbox (`--cap-drop=ALL`, `--read-only`, `--network=none` / `--internal` bridge, CPU/memory/PID limits, forced timeout kill, SHA-256 `ArtifactStore`).
- **Phase 3 — Functional Testing** (`src/ontrack/testing/`): Unit/integration/e2e pytest runner with JUnit XML, Cobertura + stdlib coverage, flakiness detection, baseline regression diffing, OpenAPI/ASGI/HTTPX API testing, and Frontend static + Playwright E2E auditing.
- **Phase 4 — Security & Authentication** (`src/ontrack/security/`):
  - **Deep AST SAST & XSS Scanner** (`SastScanner`): SQLi, command injection, unsafe deserialization (`pickle`/`yaml.load`), `verify=False`, `DEBUG=True`, weak hashes, DOM XSS + optional Bandit/Semgrep adapters.
  - **Entropy Secret Scanner** (`SecretScanner`): provider patterns (AWS, Stripe, GitHub, Slack, OpenAI, PEM keys, DB URLs) + Shannon entropy detection with automatic redaction + optional Gitleaks adapter.
  - **Dependency CVE Auditor** (`DependencyAuditor`): offline advisory checks across Python/Node + optional `pip-audit` / `trivy` adapters.
  - **Container & IaC Config Auditor** (`ContainerConfigAuditor`): committed `.env`, Docker Compose (`privileged`, `host` network, `docker.sock`), Kubernetes securityContext/limits, and Terraform (public S3 ACL, `0.0.0.0/0` sensitive ports, disabled encryption).
  - **DAST Scanner** (`DastScanner`): security headers, malicious CORS reflection, reflected XSS, SQLi error leakage, path traversal, and cookie flags over ASGI or live HTTPX.
  - **Auth / JWT / RBAC / IDOR Test Engine** (`AuthSecurityEngine`): forged `alg: none` JWT, tampered signature, expired JWT, invalid/valid login, RBAC privilege escalation, and Object-Level Authorization (IDOR/BOLA) tests.

## Quickstart

```powershell
$env:PYTHONPATH = "src"

# Phase 1: Discovery & 14-layer planning
python -m ontrack.cli layers
python -m ontrack.cli discover benchmarks/vulnerable_shop
python -m ontrack.cli plan benchmarks/vulnerable_shop --sandbox --functional --security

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

# Unified 14-layer audit (enable --functional, --security, and/or --sandbox)
python -m ontrack.cli audit benchmarks/vulnerable_shop --functional --security --json .ontrack-reports/report.json --markdown .ontrack-reports/report.md

# Self-evaluation benchmark & test suite
python -m ontrack.cli benchmark benchmarks/vulnerable_shop
pytest
```

## 12-Phase Roadmap

- [x] **Phase 1** — Project discovery, 14-layer domain model, central orchestrator, baseline static checks, benchmark harness, CLI
- [x] **Phase 2** — Secure Docker execution sandbox (resource limits, timeouts, controlled networking, artifact collection)
- [x] **Phase 3** — Functional testing (unit/integration/coverage, flakiness & regression diffing, OpenAPI/ASGI/HTTPX API testing, Frontend static & Playwright E2E)
- [x] **Phase 4** — Security & Auth (AST SAST, entropy secrets, dependency CVEs, Container/K8s/Terraform config audits, DAST, JWT/RBAC/IDOR testing)
- [ ] **Phase 5** — Database & Architecture (EXPLAIN ANALYZE, schema/index inspection, design consistency)
- [ ] **Phase 6** — Performance & Scaling (k6/Locust load/stress/spike/soak, Redis/CDN isolation)
- [ ] **Phase 7** — Infrastructure & DevOps (Checkov, Terraform/K8s audits, deployment & rollback simulation)
- [ ] **Phase 8** — Observability (structured logging runtime checks, Prometheus/Alertmanager simulation, OpenTelemetry)
- [ ] **Phase 9** — AI multi-agent orchestration (LangGraph workflows, Review Agent, hallucination checks)
- [ ] **Phase 10** — Remediation engine (AI patches, human approval, regression & security re-verification)
- [ ] **Phase 11** — Web dashboard (Next.js + FastAPI + PostgreSQL + Redis/Celery)
- [ ] **Phase 12** — Production integrations (GitHub, cloud read-only integrations, CI/CD, scheduled scans)
