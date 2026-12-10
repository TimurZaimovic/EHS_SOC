"""Acceptance criteria 15-19: KITSUNE worker, tools, output validation, audit."""
import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from app.db import make_session, set_db_context
from app.ids import new_id
from app.kitsune.output import validate_finding
from app.kitsune.providers import MockProvider
from app.kitsune.tools import MAX_CALLS_PER_RUN, ToolBox, ToolRefused
from app.kitsune.worker import MAX_ATTEMPTS, run_cycle
from tests.conftest import auth

ALWAYS = [{"days": [0, 1, 2, 3, 4, 5, 6], "start": "00:00", "end": "23:59"}]
# A moment that is inside ALWAYS in Europe/Sarajevo (avoids the 23:59-00:00 gap).
NOON = datetime.now(UTC).replace(hour=11, minute=0, second=0, microsecond=0)


# ---------------------------------------------------------------- output validation (criterion 17)

def good(ev="E" * 26):
    return {"summary": "s", "assessed_severity": "high",
            "facts": [{"statement": "f", "evidence": [ev]}],
            "hypotheses": [{"statement": "h", "confidence": "low", "evidence": [ev]}],
            "recommendations": [{"action": "a", "rationale": "r"}]}


def test_valid_finding_passes():
    f, errors = validate_finding(good(), {"E" * 26})
    assert f is not None and errors == []


@pytest.mark.parametrize("mutate,needle", [
    (lambda d: d["facts"][0].update(evidence=[]), "facts.0.evidence"),
    (lambda d: d.update(facts=[]), "facts"),
    (lambda d: d["hypotheses"][0].pop("evidence"), "hypotheses.0.evidence"),
    (lambda d: d["hypotheses"][0].update(confidence="certain"), "confidence"),
    (lambda d: d.update(run_command="rm -rf /"), "run_command"),          # no extra fields
    (lambda d: d.update(assessed_severity="catastrophic"), "assessed_severity"),
])
def test_malformed_finding_is_rejected(mutate, needle):
    d = good()
    mutate(d)
    f, errors = validate_finding(d, {"E" * 26})
    assert f is None and any(needle in e for e in errors)


def test_evidence_the_run_never_saw_is_rejected():
    f, errors = validate_finding(good("X" * 26), {"E" * 26})
    assert f is None and "never looked at" in errors[0]


# ---------------------------------------------------------------- helpers against PostgreSQL

def set_schedule(owner_engine, tenant_id, windows=ALWAYS, paused=False):
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO kitsune_schedules (tenant_id, timezone, windows, paused) "
                       "VALUES (:t, 'Europe/Sarajevo', cast(:w as jsonb), :p) "
                       "ON CONFLICT (tenant_id) DO UPDATE SET windows = excluded.windows, paused = excluded.paused, "
                       "timezone = excluded.timezone"),
                  {"t": tenant_id, "w": json.dumps(windows), "p": paused})


def clear_queue(owner_engine, tenant_id):
    with owner_engine.begin() as c:
        c.execute(text("UPDATE kitsune_queue SET state = 'done' WHERE tenant_id = :t AND state <> 'done'"),
                  {"t": tenant_id})


def queue_event(owner_engine, tenant_id, site_id, asset_id, *, category="authentication", severity="medium",
                src_ip="203.0.113.50", minutes_ago=5, enqueue=True, title="Failed logon"):
    eid = new_id()
    with owner_engine.begin() as c:
        c.execute(text(
            "INSERT INTO security_events (event_id, tenant_id, site_id, asset_id, source_type, source_id, event_time, "
            "category, severity, src_ip, raw_reference, dedup_key, title, rule_id) VALUES "
            "(:e, :t, :s, :a, 'wazuh', 'ehs-soc-01', :ts, :c, :sev, :ip, 'ref', :e, :title, '60122')"),
            {"e": eid, "t": tenant_id, "s": site_id, "a": asset_id, "ts": NOON - timedelta(minutes=minutes_ago),
             "c": category, "sev": severity, "ip": src_ip, "title": title})
        if enqueue:
            c.execute(text("INSERT INTO kitsune_queue (id, tenant_id, event_id, priority) VALUES (:id, :t, :e, 2)"),
                      {"id": new_id(), "t": tenant_id, "e": eid})
    return eid


def cycle(provider=None, now=NOON):
    s = make_session()
    try:
        return run_cycle(s, MockProvider() if provider is None else provider, now=now)
    finally:
        s.close()


def runs_for(owner_engine, event_id):
    with owner_engine.connect() as c:
        return c.execute(text("SELECT * FROM kitsune_runs WHERE input_refs @> cast(:r as jsonb) "
                              "ORDER BY started_at, id"), {"r": json.dumps([event_id])}).all()


def queue_state(owner_engine, event_id):
    with owner_engine.connect() as c:
        return c.execute(text("SELECT state, attempts FROM kitsune_queue WHERE event_id = :e"), {"e": event_id}).one()


def audit_actions(owner_engine, run_id):
    with owner_engine.connect() as c:
        return c.execute(text("SELECT action, outcome, actor_type, details FROM audit_records "
                              "WHERE target_id = :r OR details->>'run_id' = :r ORDER BY occurred_at, id"),
                         {"r": run_id}).all()


# ---------------------------------------------------------------- schedule gating (criterion 16)

@pytest.mark.parametrize("windows,paused", [([], False), (ALWAYS, True)])
def test_nothing_is_analysed_on_a_break_or_while_paused(world, owner_engine, windows, paused):
    clear_queue(owner_engine, world.tenant_b)
    set_schedule(owner_engine, world.tenant_b, windows=windows, paused=paused)
    eid = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b)
    cycle()
    assert runs_for(owner_engine, eid) == []
    assert queue_state(owner_engine, eid).state == "pending"


def test_nothing_is_analysed_without_a_provider(world, owner_engine):
    clear_queue(owner_engine, world.tenant_b)
    set_schedule(owner_engine, world.tenant_b)
    eid = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b)
    s = make_session()
    try:
        run_cycle(s, None, now=NOON)
    finally:
        s.close()
    assert runs_for(owner_engine, eid) == [] and queue_state(owner_engine, eid).state == "pending"


# ---------------------------------------------------------------- a normal run (criteria 17, 19)

def test_run_produces_an_evidence_backed_finding_and_is_fully_audited(world, owner_engine):
    clear_queue(owner_engine, world.tenant_b)
    set_schedule(owner_engine, world.tenant_b)
    earlier = [queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b, minutes_ago=30 + i,
                           enqueue=False) for i in range(3)]
    eid = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b)

    stats = cycle()
    assert stats.runs.get("succeeded", 0) >= 1
    [run] = runs_for(owner_engine, eid)
    assert run.status == "succeeded" and run.model_provider == "mock"
    assert run.prompt_template_version == "kitsune-triage-v1" and run.finished_at is not None
    out = run.output
    assert out["facts"] and all(f["evidence"] for f in out["facts"])
    cited = {e for f in out["facts"] + out["hypotheses"] for e in f["evidence"]}
    assert eid in cited and set(earlier) <= cited
    assert out["hypotheses"][0]["confidence"] == "medium"          # repeated authentication events
    assert out["assessed_severity"] == "high"                       # escalated one step from medium
    assert "no AI model was used" in out["summary"]
    assert [c["tool"] for c in run.tool_calls] == [
        "get_event", "get_asset", "recent_events_for_asset", "recent_events_by_source_ip"]
    assert queue_state(owner_engine, eid) == ("done", 1)

    actions = audit_actions(owner_engine, run.id)
    assert [a.action for a in actions].count("kitsune.tool_call") == 4
    run_audit = [a for a in actions if a.action == "kitsune.run"]
    assert len(run_audit) == 1 and run_audit[0].outcome == "success" and run_audit[0].actor_type == "kitsune"


# ---------------------------------------------------------------- tenant isolation (criterion 15)

def test_tools_cannot_reach_another_tenant(world, owner_engine):
    other = queue_event(owner_engine, world.tenant_a, world.site_a, world.asset_a, enqueue=False)
    s = make_session()
    try:
        set_db_context(s, tenant_id=world.tenant_b)
        tools = ToolBox(s, world.tenant_b, new_id(), "test")
        assert tools.call("get_event", event_id=other) is None
        assert tools.call("get_asset", asset_id=world.asset_a) is None
        assert tools.call("recent_events_for_asset", asset_id=world.asset_a) == []
        assert other not in tools.seen_event_ids
    finally:
        s.rollback()
        s.close()


class CrossTenantProvider(MockProvider):
    """Tries to read another tenant's event and cite it."""
    def __init__(self, foreign_id):
        self.foreign = foreign_id

    def analyze(self, event_id, tools):
        out = super().analyze(event_id, tools)
        tools.call("get_event", event_id=self.foreign)  # not found
        out["facts"].append({"statement": "Borrowed from elsewhere", "evidence": [self.foreign]})
        return out


def test_citing_another_tenants_event_rejects_the_output(world, owner_engine):
    clear_queue(owner_engine, world.tenant_b)
    set_schedule(owner_engine, world.tenant_b)
    eid = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b)
    cycle(CrossTenantProvider(world.event_a))
    [run] = runs_for(owner_engine, eid)
    assert run.status == "rejected_output"
    assert "never looked at" in run.output["errors"][0]
    assert "secret-of" not in json.dumps(run.output) + json.dumps(run.tool_calls)
    assert queue_state(owner_engine, eid).state == "pending"   # retried later, up to MAX_ATTEMPTS


# ---------------------------------------------------------------- no prohibited actions (criterion 18)

class RogueProvider(MockProvider):
    def analyze(self, event_id, tools):
        for name, args in (("delete_event", {"event_id": event_id}), ("run_shell", {"cmd": "whoami"}),
                           ("isolate_host", {"asset_id": "x"}), ("get_event", {"event_id": event_id, "sql": "1"})):
            with pytest.raises(ToolRefused):
                tools.call(name, **args)
        return super().analyze(event_id, tools)


def test_tools_outside_the_allowlist_are_refused_and_audited(world, owner_engine):
    clear_queue(owner_engine, world.tenant_b)
    set_schedule(owner_engine, world.tenant_b)
    eid = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b)
    cycle(RogueProvider())
    [run] = runs_for(owner_engine, eid)
    assert run.status == "succeeded"
    refused = [c for c in run.tool_calls if c["outcome"] == "refused"]
    assert [c["tool"] for c in refused] == ["delete_event", "run_shell", "isolate_host", "get_event"]
    denied = [a for a in audit_actions(owner_engine, run.id) if a.action == "kitsune.tool_call" and a.outcome == "denied"]
    assert len(denied) == 4
    run_audit = [a for a in audit_actions(owner_engine, run.id) if a.action == "kitsune.run"][0]
    assert run_audit.details["refused_tool_calls"] == 4
    with owner_engine.connect() as c:  # nothing was deleted
        assert c.execute(text("SELECT count(*) FROM security_events WHERE event_id = :e"), {"e": eid}).scalar() == 1


def test_tool_call_budget():
    tools = ToolBox.__new__(ToolBox)
    tools.calls = [{}] * MAX_CALLS_PER_RUN
    tools._tools = {}
    with pytest.raises(ToolRefused, match="budget"):
        tools.call("get_event", event_id="E" * 26)


# ---------------------------------------------------------------- failures and retries

class CrashingProvider(MockProvider):
    def analyze(self, event_id, tools):
        tools.call("get_event", event_id=event_id)
        raise TimeoutError("model timed out")


def test_provider_failure_is_recorded_and_retried_then_dead_lettered(world, owner_engine):
    clear_queue(owner_engine, world.tenant_b)
    set_schedule(owner_engine, world.tenant_b)
    eid = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b)
    for n in range(1, MAX_ATTEMPTS + 1):
        cycle(CrashingProvider())
        assert queue_state(owner_engine, eid) == ("pending" if n < MAX_ATTEMPTS else "dead_letter", n)
    runs = runs_for(owner_engine, eid)
    assert [r.status for r in runs] == ["failed"] * MAX_ATTEMPTS
    assert runs[0].output == {"errors": ["provider error: TimeoutError"]}
    # The tool call made before the crash is still audited.
    assert [a.action for a in audit_actions(owner_engine, runs[0].id)].count("kitsune.tool_call") == 1


def test_abandoned_claims_return_to_the_queue(world, owner_engine):
    clear_queue(owner_engine, world.tenant_b)
    set_schedule(owner_engine, world.tenant_b)
    eid = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b)
    with owner_engine.begin() as c:
        c.execute(text("UPDATE kitsune_queue SET state = 'in_progress', attempts = 1, claimed_at = :t "
                       "WHERE event_id = :e"), {"e": eid, "t": NOON - timedelta(hours=1)})
    cycle()
    assert queue_state(owner_engine, eid) == ("done", 2)


# ---------------------------------------------------------------- API: findings and review

def test_findings_api_review_and_isolation(client, world, owner_engine):
    clear_queue(owner_engine, world.tenant_a)
    set_schedule(owner_engine, world.tenant_a)
    eid = queue_event(owner_engine, world.tenant_a, world.site_a, world.asset_a)
    cycle()
    [run] = runs_for(owner_engine, eid)

    found = client.get(f"/api/v1/kitsune/findings?event_id={eid}", headers=auth("alice-admin-a")).json()
    assert [f["id"] for f in found] == [run.id] and found[0]["output"]["facts"]
    assert client.get(f"/api/v1/kitsune/findings?event_id={eid}", headers=auth("bob-admin-b")).json() == []

    # Viewers can read but not review; tenant B can't review A's finding.
    body = {"disposition": "accepted", "note": "Matches the helpdesk ticket"}
    assert client.put(f"/api/v1/kitsune/findings/{run.id}/review", json=body,
                      headers=auth("vera-viewer-a")).status_code == 403
    assert client.put(f"/api/v1/kitsune/findings/{run.id}/review", json=body,
                      headers=auth("bob-admin-b")).status_code == 404
    assert client.put(f"/api/v1/kitsune/findings/{run.id}/review", json=body,
                      headers=auth("sam-analyst-a")).status_code == 204

    with owner_engine.connect() as c:
        r = c.execute(text("SELECT disposition, disposition_by FROM kitsune_runs WHERE id = :r"), {"r": run.id}).one()
        a = c.execute(text("SELECT reason, details FROM audit_records WHERE action = 'kitsune.finding.review' "
                           "AND target_id = :r"), {"r": run.id}).one()
    assert r.disposition == "accepted" and r.disposition_by == "01JUSERSAMAAAAAAAAAAAAAAAA"
    assert a.reason == "Matches the helpdesk ticket" and a.details["disposition"] == "accepted"

    st = client.get("/api/v1/kitsune/status", headers=auth("alice-admin-a")).json()
    assert st["last_successful_analysis"] is not None
