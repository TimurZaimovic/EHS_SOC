# Acceptance status – v0.1 foundation

Status of the handover's 19 acceptance criteria. "Tested" means an automated test in
`backend/tests/` passes against PostgreSQL 16. Nothing here is production-validated.

| # | Criterion | Status |
|---|---|---|
| 1 | Tenant cannot enumerate, read, export or modify another tenant's data | **Tested** for read/modify (API + RLS). Export not built yet |
| 2 | EHS analysts access only assigned tenants | **Tested** |
| 3 | Customer Managed works without EHS SOC access | Model supports it (tenant roles only); workflow tests in Sprint 3 |
| 4 | Managed/Hybrid preserve approvals and audit | Audit in place; approval workflows not built |
| 5 | Enrollment tenant/site-bound, short-lived, revocable | **Tested** (API, fake Wazuh). Lab validation against Wazuh 4.14.11 pending |
| 6 | Agent/Sensor outages generate alerts | Not built (Sprint 2: last-seen monitor) |
| 7 | End-to-end events attributed to tenant and site | **Tested** with Wazuh alert fixtures; live pilot test pending |
| 8 | 180-day retention verified | Not built (needs indexer ISM policy + tests) |
| 9 | On-prem monitoring during WAN loss | Not built (Phase 7) |
| 10 | Remote EHS access approved, time-limited, revocable | Not built (access_grants next) |
| 11 | Backup restoration tested | Not built |
| 12 | Tenant export and deletion tested | Not built |
| 13 | Incident evidence retention tested | Not built (incidents in Sprint 3) |
| 14 | Standard telemetry contains no clinical content | Partly: normalizer drops free text; **tested** that a PHI string in full_log is not stored. Suricata payloads disabled in pilot config |
| 15 | KITSUNE cannot retrieve another tenant's data | Schema/RLS ready; KITSUNE worker in Sprint 2 |
| 16 | KITSUNE breaks don't interrupt deterministic detection | By design (ingestion has no KITSUNE dependency); schedule/status **tested** |
| 17 | KITSUNE cites evidence, separates facts/hypotheses | Sprint 2 (output schema validation) |
| 18 | KITSUNE cannot execute prohibited actions | Sprint 2 (tool allowlist; no write tools exist) |
| 19 | Every AI run and tool action audited | `kitsune_runs` table ready; Sprint 2 |

## Sprint 2 progress

1. **Done:** React portal (`frontend/`): Keycloak PKCE sign-in, tenant switcher, overview, events,
   assets, KITSUNE status/schedule/pause, audit log. 37 frontend tests. Not yet tested against a
   live Keycloak; production hosting (nginx + CSP) still to do. See ADR-0005.
   API additions: `/me` returns roles and permissions per tenant and omits expired memberships;
   KITSUNE status returns the schedule and pause reason.

Remaining:

2. Agent last-seen monitor → platform-health events (criterion 6)
3. KITSUNE worker with mock provider: queue processing within windows, evidence-referenced
   output schema, tool allowlist, run audit (criteria 15–19)
4. Access grants (time-limited EHS support access, criterion 10)
5. Lab validation of the pilot scripts on EHS-SOC-01/02/03
