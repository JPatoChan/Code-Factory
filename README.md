# CodeFactory

**Detect. Remediate. Validate.**

A security remediation platform designed to unify vulnerability detection, AI-assisted code remediation, isolated validation, and automated pull request workflows.

Developed by Pako Analytics.

![Status](https://img.shields.io/badge/status-in%20development-orange)
![Go](https://img.shields.io/badge/backend-Go-00ADD8)
![Python](https://img.shields.io/badge/remediation-Python-3776AB)
![React](https://img.shields.io/badge/frontend-React-61DAFB)
![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL-4169E1)
![Docker](https://img.shields.io/badge/deployment-Docker-2496ED)

## Overview

CodeFactory explores how security scanning and software remediation can be coordinated through a centralized, service-oriented platform.

The project is designed to bring vulnerability discovery, prioritization, remediation, and validation into a single workflow while maintaining explicit repository authorization and traceability.

## Application Screenshots

The following screenshots use synthetic demonstration data.

### Overview Dashboard

Monitor service availability, registered repositories, security activity, and vulnerability severity distribution.

![Overview Dashboard](docs/screenshots/Overview.png)

### Repository Management

Register and manage repositories, track authorization status, and maintain a centralized repository inventory.

![Repository Management](docs/screenshots/Repositories.png)

### Security Findings

Review and investigate security findings through a searchable inventory with severity, scanner, and repository filters.

![Security Findings](docs/screenshots/Security-Findings.png)

## Current Features

- Service health monitoring
- Persistent repository registration and management
- Explicit repository authorization controls
- Database-backed security metrics
- Searchable and filterable security findings inventory
- Expandable finding details
- Severity-based vulnerability classification
- Scan execution and finding persistence models
- API key authentication with constant-time credential comparison
- Validated, persisted scanner selection per scan execution
- Enforced repository authorization before scan initiation and execution
- Duplicate scan execution prevention through atomic status transitions
- Persistent audit event logging for scan lifecycle actions
- Read-only audit events API with bounded pagination
- REST API endpoints for repository and finding management
- Reproducible synthetic demonstration data
- Containerized application services

## Technology Stack

| Layer | Technology |
|---|---|
| Orchestration | Go |
| Remediation service | Python, FastAPI |
| Frontend | React, TypeScript, Vite |
| Database | PostgreSQL |
| Supporting infrastructure | Redis |
| Static analysis | Semgrep |
| Dependency and infrastructure scanning | Trivy |
| Secret detection | Gitleaks |
| Deployment | Docker Compose, Nginx |
| Frontend testing | Vitest, React Testing Library |

## Architecture

```mermaid
flowchart TD
    UI[React Web Application]
    API[Go Orchestrator]
    DB[(PostgreSQL)]
    REDIS[(Redis)]
    SCAN[Security Scanner Adapters]
    REM[Python Remediation Service]
    SEM[Semgrep]
    TRI[Trivy]
    GIT[Gitleaks]

    UI --> API
    API --> DB
    API --> REDIS
    API -.-> SCAN
    API -.-> REM
    SCAN --> SEM
    SCAN --> TRI
    SCAN --> GIT
```

The architecture separates orchestration, persistence, security scanning, remediation, and presentation into independently maintainable components.

Dashed connections represent workflow integrations that remain under development or require end-to-end validation.

## Project Structure

```text
Code-Factory/
├── db/
│   ├── migrations/
│   └── seed.sql
├── docs/
│   └── screenshots/
├── infra/
├── sandbox/
├── security/
│   └── scanners/
├── services/
│   ├── orchestrator/
│   └── remediation/
└── web/
```

## Getting Started

### Prerequisites

- Git
- Docker
- Docker Compose

### Clone and Start

```bash
git clone https://github.com/JPatoChan/Code-Factory.git
cd Code-Factory
export ORCHESTRATOR_API_KEY="$(openssl rand -hex 32)"
docker compose up -d --build
```

Verify that the application services are running:

```bash
docker compose ps
```

### Service Endpoints

| Service | Address |
|---|---|
| Web application | http://localhost:3000 |
| Orchestrator API | http://localhost:8080 |
| Remediation service | http://localhost:8000 |

When using GitHub Codespaces, forward port 3000 to access the web application.

### Configuration

| Variable | Required | Description |
|---|---|---|
| ORCHESTRATOR_API_KEY | Yes | API key protecting all `/api/` endpoints. Clients must send it in the `X-API-Key` header. The web container injects it server-side through the Nginx proxy, so it is never exposed to the browser. |
| POSTGRES_PASSWORD | Yes | Database password used by Docker Compose. |
| LOG_LEVEL | No | Orchestrator log level (default `INFO`). |

If `ORCHESTRATOR_API_KEY` is not configured, the orchestrator fails securely: all API requests are rejected while health probes (`/healthz`, `/readyz`) remain available. The key is never logged.

## Demonstration Data

CodeFactory includes a reproducible synthetic dataset for exploring the application without scanning external repositories.

After the services are running and database migrations have completed, execute:

```bash
docker compose exec -T postgres sh -c \
  'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1' \
  < db/seed.sql
```

The demonstration dataset includes:

| Metric | Count |
|---|---:|
| Registered repositories | 3 |
| Scan execution records | 4 |
| Total security findings | 15 |
| Critical findings | 4 |
| High findings | 5 |
| Medium findings | 3 |
| Low findings | 3 |

All demonstration findings are synthetic and do not represent actual vulnerabilities discovered in external repositories.

The seed script replaces existing records associated with the demonstration repositories. Use it in a development environment only.

## API Reference

All `/api/` endpoints require the `X-API-Key` header. Selected implemented endpoints:

| Method | Endpoint | Description |
|---|---|---|
| GET | /api/v1/dashboard/metrics | Aggregated security metrics |
| GET | /api/v1/repositories | List registered repositories |
| POST | /api/v1/repositories | Register a repository |
| DELETE | /api/v1/repositories/{id} | Remove a repository |
| GET | /api/v1/repositories/{id}/findings | List repository findings |
| POST | /api/v1/repositories/{id}/scans | Initiate a scan (requires authorized repository) |
| POST | /api/v1/scans/{id}/execute | Execute a queued scan (403 if unauthorized, 409 if not queued) |
| GET | /api/v1/scans/{id}/findings | List scan findings |
| GET | /api/v1/audit-events | List audit events (paginated, max 200 per page) |

## Testing

### Frontend

```bash
cd web
corepack enable
pnpm install --frozen-lockfile
pnpm test
pnpm build
```

Current frontend tests cover navigation, service health rendering, API failure handling, and security findings page rendering.

### Go Backend

```bash
cd services/orchestrator
go build ./...
go test ./...
```

## Security and Design Principles

- Explicit authorization before repository scanning, enforced at scan initiation and execution
- Separation of orchestration and remediation responsibilities
- Persistent security findings and execution records
- Database-backed audit events for scan lifecycle actions
- Traceable remediation and validation workflows
- Isolated execution as a design objective
- Clear distinction between demonstration and real security data

## Risk Scoring

Each finding receives a deterministic, heuristic risk score (0–100), computed in the orchestrator (`internal/risk`) with no AI or external API dependencies. It is distinct from the standardized CVSS base score, which is stored and displayed separately when a scanner reports one.

```text
risk = clamp(round(0.7·S + 3.0·C) + Wcat + Wcred, 0, 100)
```

| Term | Meaning |
|---|---|
| S | Severity base: critical 90, high 70, medium 45, low 20, info 5, unknown 30 |
| C | CVSS base score (0–10) when reported; defaults to S/10 (neutral) when missing |
| Wcat | Category weight: secret +8, vulnerability +4, dependency/misconfiguration 0, code-quality −8 |
| Wcred | Secrets only: high-impact credential classes (payment, cloud, VCS, private keys) +7, other secrets +3 |

Repository risk score = `round(0.8·max + 0.2·avgTop10)` over finding scores — the worst finding dominates, while density of severe findings raises it, without relying on raw counts. Scores are persisted, exposed via the findings and dashboard APIs, backfilled on startup for pre-existing findings, and used as the default sort on the findings page.

## Development Roadmap

### Foundation

- [x] Containerized service architecture
- [x] Database schema and migrations
- [x] Repository management
- [x] Service health monitoring
- [x] Security metrics dashboard
- [x] Security findings inventory
- [x] Reproducible demonstration dataset

### Security Automation

- [ ] End-to-end scanner execution validation
- [ ] Finding normalization and deduplication validation
- [ ] AI-assisted patch generation
- [ ] Isolated patch application
- [ ] Automated build and test validation
- [ ] Post-remediation security rescanning

### Workflow Management

- [ ] Remediation jobs interface
- [ ] Automated pull request workflows
- [ ] Audit log interface
- [ ] Configurable scanning policies
- [ ] Scheduled security scans

## Project Status

CodeFactory is an active engineering project and is not currently intended for production security operations.

The containerized application, database-backed dashboard, repository inventory, and security findings interface are operational. Scanner execution and autonomous remediation workflows remain under development and require further validation.

## Author

Patrick Nance | Pako Analytics

