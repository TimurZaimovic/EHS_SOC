# Acceptance status

Status of the handover's 19 acceptance criteria. "Tested" means an automated test in
`backend/tests/` passes against PostgreSQL 16. Nothing here is production-validated.

| # | Criterion | Status |
|---|---|---|
| 1 | Tenant cannot enumerate, read, export or modify another tenant's data | **Tested** for read/modify (API + RLS). Export not built yet |
| 2 | EHS analysts access only assigned tenants | **Tested** |
| 3 | Customer Managed works without EHS SOC access | Model supports it (tenant roles only); workflow tests in Sprint 3 |
| 4 | Managed/Hybrid preserve approvals and audit | Audit in place; approval workflows not built |
| 5 | Enrollment tenant/site-bound, short-lived, revocable | **Tested** (API, fake Wazuh). Lab validation against Wazuh 4.14.11 pending |
| 6 | Agent/Sensor outages generate alerts | **Tested** for agents (fake Wazuh API): offline, never-connected and recovery events, no mass alerts when the Wazuh manager itself is unreachable. The Suricata sensor host is covered by its own Wazuh agent. Lab check pending. Manager/indexer outage alerting not built |
| 7 | End-to-end events attributed to tenant and site | **Tested** with Wazuh alert fixtures; live pilot test pending |
| 8 | 180-day retention verified | Not built (needs indexer ISM policy + tests) |
| 9 | On-prem monitoring during WAN loss | Not built (Phase 7) |
| 10 | Remote EHS access approved, time-limited, revocable | **Tested**: support engineers request access per tenant; only that tenant's admin can approve (never self-approval, also a DB constraint); access ends on time, can be ended early, is limited to its scope and tenant, needs MFA; every step and every request under a grant is audited. ADR-0007 |
| 11 | Backup restoration tested | Not built |
| 12 | Tenant export and deletion tested | Not built |
| 13 | Incident evidence retention tested | Not built (incidents in Sprint 3) |
| 14 | Standard telemetry contains no clinical content | Partly: normalizer drops free text; **tested** that a PHI string in full_log is not stored. Suricata payloads disabled in pilot config |
| 15 | KITSUNE cannot retrieve another tenant's data | **Tested**: tools run in tenant context (RLS) with explicit tenant filters; another tenant's ids are not found; citing them rejects the output |
| 16 | KITSUNE breaks don't interrupt deterministic detection | **Tested**: worker analyses only inside windows, not while paused or without a provider; ingestion has no KITSUNE dependency |
| 17 | KITSUNE cites evidence, separates facts/hypotheses | **Tested**: strict output schema (facts, hypotheses with confidence, recommendations); every fact and hypothesis must cite events the run actually looked at, else the output is rejected |
| 18 | KITSUNE cannot execute prohibited actions | **Tested**: four read-only tools on an allowlist; any other tool name, unexpected argument or budget overrun is refused and audited. No write tools exist |
| 19 | Every AI run and tool action audited | **Tested**: each run stored (model, prompt template version, inputs, tool calls, output) with a `kitsune.run` audit record; each tool call has its own audit record, including calls made before a provider crash. Human review (accept/reject/escalate) is audited |

## Sprint 2 progress

1. **Done:** React portal (`frontend/`): Keycloak PKCE sign-in, tenant switcher, overview, events,
   assets, KITSUNE status/schedule/pause, audit log. 37 frontend tests. Not yet tested against a
   live Keycloak; production hosting (nginx + CSP) still to do. See ADR-0005.
   API additions: `/me` returns roles and permissions per tenant and omits expired memberships;
   KITSUNE status returns the schedule and pause reason.

2. **Done:** agent health worker (`python -m app.workers agent-health`): reads Wazuh keep-alives,
   updates last seen, raises "stopped reporting", "never connected" and "reporting again"
   platform events, audits each status change. Portal shows agent status. Migration 0002.
3. **Done:** KITSUNE worker (`python -m app.workers kitsune`) with the test provider: windows,
   tool allowlist, evidence-validated findings, retries and dead-lettering, full audit. Findings
   API and human review; portal shows findings on events and on the KITSUNE page. ADR-0006,
   migration 0003.

4. **Done:** portal production container (`frontend/Dockerfile`): nginx 1.30, strict CSP and
   security headers, runtime settings, non-root, smoke test in CI. Full sign-in verified in a
   browser against a stand-in identity server and the real API.

5. **Done:** support access grants (criterion 10): API, migration 0004, portal page for tenant
   admins (approve/reject/end, count in the menu) and engineers (request, banner while active).

Remaining:

6. Lab validation of the pilot scripts on EHS-SOC-01/02/03
7. Alerting when the Wazuh manager, indexer or ingestion itself stops (platform health channel)
