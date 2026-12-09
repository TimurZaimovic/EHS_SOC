# ADR-0004: Agent enrollment without a shared secret (Wazuh 4.14)

- Status: Accepted for pilot; **validate against Wazuh 4.14.11 in the lab**
- Date: 2026-12-09

## Problem

Wazuh 4.x enrollment on 1515/TCP uses one shared password for all agents. The design
forbids long-lived shared secrets in installers (System Design §10.1).

## Decision

1. A Tenant Admin creates an **enrollment token** for one site in the EHS portal.
   - Single use, expires after 60 minutes by default (max 24 h), revocable.
   - Shown once. Only its SHA-256 hash is stored.
2. The EHS installer wrapper on the endpoint calls
   `POST /api/v1/agent-enrollment/exchange` with the token and hostname.
3. The EHS API atomically redeems the token (`ehs_redeem_enrollment_token`), learns the
   tenant and site, then registers the agent through the **Wazuh server API**
   (`POST /agents`, then assigns group `t-<tenant>-s-<site>`).
4. The API returns the **per-agent client key** and manager address. The installer
   imports the key (`manage_agents -i` / `agent-auth` equivalent) and starts the agent.
5. If Wazuh registration fails, the transaction rolls back and the token stays unused.

Port 1515 is disabled on the manager (`<auth><disabled>yes</disabled></auth>`).

## Consequences

- Each agent has a unique key; revoking an agent removes it in Wazuh and EHS.
- The EHS API needs a Wazuh API account limited to agent registration and group
  assignment (RBAC policy in `deploy/pilot/soc-01-wazuh/`).
- Wazuh 5.0 has native single-use enrollment tokens. At migration, the exchange
  endpoint can mint a 5.x token instead of a client key.
