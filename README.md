# EHS Security Center

**EHS Security Center – SOC – Powered by AI KITSUNE**

Multi-tenant security and infrastructure monitoring platform by EHS Group.

> **Status: v0.2 in progress (pre-alpha).** This repository contains the platform
> foundation and the internal-pilot install scripts. It is **not** production-ready
> and nothing here should be pointed at customer or production healthcare systems.
> See `docs/acceptance-status.md` for what is implemented vs. planned.

## Repository layout

| Path | Contents |
|---|---|
| `backend/` | FastAPI modular monolith: tenancy, identity, assets, agents, enrollment, events, audit, KITSUNE |
| `backend/alembic/` | Database migrations (PostgreSQL 16, Row-Level Security) |
| `backend/tests/` | Tenant-isolation, enrollment, audit, normalization and schedule tests |
| `frontend/` | React portal: overview, events, assets, KITSUNE, audit. `npm run demo` runs it with sample data |
| `deploy/docker-compose.dev.yml` | Local dev stack: PostgreSQL, Keycloak, API |
| `deploy/keycloak/` | Dev Keycloak realm (`ehs`) |
| `deploy/pilot/` | Internal pilot install scripts + runbook (Wazuh, Suricata, Greenbone, WatchGuard Firebox) |
| `docs/adr/` | Architecture Decision Records |

## Pinned versions (internal pilot)

| Component | Pin | Notes |
|---|---|---|
| Wazuh (manager, indexer, dashboard, agents) | **4.14.11** | 5.0 is a release candidate; re-evaluate at 5.0 GA + first patch. See ADR-0002 |
| Suricata | **8.0.8** | 7.x is EOL since 2026-07-07 |
| Greenbone Community Edition | Official community containers (Docker Compose) | Ubuntu 24.04 host |
| Pilot VM OS | Ubuntu Server 24.04 LTS | |
| PostgreSQL | 16 | |
| Python | 3.12+ | |

## Quick start (development)

```bash
# 1. Start Postgres + Keycloak + API
cd deploy && cp .env.example .env   # edit secrets first
docker compose -f docker-compose.dev.yml up -d

# 2. Run tests locally (needs a PostgreSQL 16 you can create databases on)
cd backend
pip install -e ".[dev]"
EHS_TEST_DB_ADMIN_URL=postgresql+psycopg://postgres@localhost/postgres pytest -q

# Workers (run by docker compose; or by hand):
#   python -m app.workers kitsune         KITSUNE analysis, test provider, inside windows only
#   python -m app.workers ingest-wazuh    Wazuh alerts -> events   (needs Wazuh, --profile wazuh)
#   python -m app.workers agent-health    agent keep-alives -> offline/recovery events (same)

# 3. Portal (separate terminal)
cd frontend && npm install && npm run dev   # http://localhost:5173
# or, with sample data and no backend:  npm run demo
# The production-style portal container runs in the dev stack at http://localhost:8088
# (frontend/deploy/README.md)
```

## Non-negotiable design rules

1. `tenant_id` is always assigned by the server, from validated identity and membership. Clients can never set it.
2. Authorization is deny-by-default. PostgreSQL RLS is a second layer, not a replacement.
3. Read-only and monitoring-only. No automated blocking, containment or remediation.
4. Collect security telemetry, not clinical content.
5. KITSUNE is analysis-only, runs on a schedule, and is never presented as 24/7 coverage.
   Deterministic detection and alerting never depend on it.
