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

8. **Cost controls (added 2026-12-22).** Only events at or above a minimum severity are
   queued (default medium); within a group window (default 60 minutes) only the first event
   per asset and rule (for network alerts also per source IP, because they belong to the sensor
   or firewall that saw them) is queued; queued items older than a maximum age (default 24 hours) are
   skipped; each tenant has a daily limit on paid runs (default 500; mock runs are neither counted nor capped). Detection and alerting are not
   affected: every event is stored either way.

## Consequences

- Two providers exist: the deterministic test provider (`mock`) and the Claude API
  (`anthropic`, model `claude-haiku-5-5` by default, chosen by the owner on 2026-12-22 for
  cost). The Claude provider uses the same four tools through the ToolBox, constrains its
  answer to the finding schema with structured outputs, and is validated by the worker like
  any other provider. Its system prompt tells the model to treat tool data as untrusted.
- With `anthropic`, event metadata leaves the platform for Anthropic's API. The API key is
  given to the KITSUNE worker container only.
- Prompt-injection testing against the real model is required before it is relied on for any
  tenant (pilot README, "KITSUNE with Claude Haiku 5.5").
- Prompt template changes must bump the provider's prompt template version
  (`kitsune-triage-v1` for the mock, `kitsune-claude-v1` for Claude) so findings stay traceable.
