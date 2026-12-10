# ADR-0006: KITSUNE run guardrails

- Status: Proposed
- Date: 2026-12-10

## Context

KITSUNE analyses tenant telemetry with a language model. The model may be wrong, may be
manipulated by content inside the data it reads, and must never see or act on another
tenant's data (acceptance criteria 15–19).

## Decision

1. **Schedule-gated.** The worker analyses a tenant only when its status is "Analysing"
   (inside a window, not paused, provider configured). Detection and alerting never depend
   on it.
2. **Tenant-bound, read-only tools.** The model gets exactly four lookups (`get_event`,
   `get_asset`, `recent_events_for_asset`, `recent_events_by_source_ip`). Each runs in the
   tenant's database context (RLS) and also filters by tenant explicitly. Arguments are
   validated; unknown arguments are refused. There are no write, send or execute tools; any
   other tool name is refused. A run may make at most 12 calls.
3. **Metadata only.** Tools return normalised event metadata. Raw source records, which can
   contain free text, are never passed to the model.
4. **Validated output.** The model returns a strict structure: summary, assessed severity,
   facts, hypotheses (with confidence) and recommendations. Every fact and hypothesis cites
   event ids, and every cited id must be one the run actually looked at. Anything else is
   stored as `rejected_output` and never shown as a finding.
5. **Full record.** Each run stores provider, model id, prompt template version, inputs,
   every tool call (allowed or refused) and the output. A `kitsune.run` audit record and one
   `kitsune.tool_call` record per call are written, including when the provider crashes.
6. **People decide.** Recommendations are suggestions. A person with `kitsune:review`
   accepts, rejects or escalates a finding; the decision and note are audited.
7. **Retries.** A failed or rejected run returns the event to the queue, up to 3 attempts,
   then dead-letters it. Items left "in progress" by a crashed worker return to the queue
   after 15 minutes.

## Consequences

- Only the deterministic test provider exists. A real model must implement the same
  provider interface; prompt-injection testing against it is required before it is enabled
  for any tenant.
- Prompt template changes must bump `PROMPT_TEMPLATE_VERSION` so findings stay traceable.
