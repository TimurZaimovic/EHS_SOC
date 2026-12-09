# ADR-0001: Technology stack for v0.1

- Status: Proposed (pending EHS team confirmation)
- Date: 2026-12-09

## Decision

| Layer | Choice | Why |
|---|---|---|
| API / business logic | Python 3.12+, FastAPI, Pydantic v2 | Strong ecosystem for security integrations (Wazuh/OpenSearch APIs, vSphere, AI SDKs); fast to build and test |
| Persistence | PostgreSQL 16, SQLAlchemy 2, Alembic | RLS for defence-in-depth tenant isolation; mature migrations |
| Identity | Keycloak (OIDC/OAuth 2.0) | Open source, MFA, customer federation, runs on-premise (needed for the on-prem package) |
| Background work | PostgreSQL work queue (`FOR UPDATE SKIP LOCKED`) | No extra infrastructure in v0.1. Move to RabbitMQ when measured load requires it (System Design §21) |
| Frontend | React + TypeScript (Vite) | Planned for Sprint 2 |
| Packaging | Docker Compose (dev/pilot) | Same images later for hosted and on-prem |

## Architecture style

Modular monolith (System Design §6). Each module (`tenancy`, `identity`, `assets`,
`agents`, `ingestion`, `events`, `incidents`, `audit`, `kitsune`) owns its tables and
exposes functions; modules do not reach into each other's tables directly.
Ingestion and KITSUNE workers run as separate processes from the same codebase.

## Consequences

- If the EHS team prefers another language (e.g. .NET), switch now; the schema,
  RLS design, API contract and tests carry over conceptually.
