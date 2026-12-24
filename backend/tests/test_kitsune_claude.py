"""KITSUNE with the Claude API provider, and the queue's cost controls.

No request ever leaves the test: the provider gets a scripted fake client.
"""
import json
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest
from sqlalchemy import text

from app.config import Settings, get_settings
from app.db import make_session, set_db_context
from app.ids import new_id
from app.kitsune import anthropic_provider as ap
from app.kitsune.providers import get_provider, is_configured
from app.kitsune.queue import enqueue
from app.kitsune.tools import ToolBox
from tests.test_kitsune_worker import (NOON, audit_actions, clear_queue, cycle, queue_event, queue_state,
                                       runs_for, set_schedule)


# Events here are 10 hours old, so they stay out of the "most recent" lists other KITSUNE
# tests look at on the same asset.
OLD = 600


# ---------------------------------------------------------------- fake Claude API client

def usage(i=1000, o=200):
    return NS(input_tokens=i, output_tokens=o, cache_read_input_tokens=0, cache_creation_input_tokens=0)


def tool_use(name, **args):
    return NS(type="tool_use", id=f"tu_{new_id()}", name=name, input=args)


def reply(stop, *blocks, **extra):
    return NS(stop_reason=stop, content=[NS(type="thinking", thinking="", signature="sig"), *blocks],
              usage=usage(), **extra)


def final(finding):
    return reply("end_turn", NS(type="text", text=json.dumps(finding)))


class FakeClient:
    """Plays back scripted responses; each may be a callable taking the request kwargs."""

    def __init__(self, script):
        self.script = list(script)
        self.requests = []
        self.messages = self

    def create(self, **kw):
        self.requests.append(json.loads(json.dumps(kw, default=lambda o: vars(o))))
        step = self.script.pop(0)
        return step(kw) if callable(step) else step


def claude(script):
    return ap.AnthropicProvider(api_key=None, model_id="claude-haiku-5-5", effort="medium", max_tokens=8000,
                                client=FakeClient(script))


def finding(*evidence):
    return {"summary": "Repeated failed logons on beta-dc01.", "assessed_severity": "high",
            "facts": [{"statement": "Failed logon detected.", "evidence": list(evidence)}],
            "hypotheses": [{"statement": "Password guessing.", "confidence": "medium", "evidence": list(evidence)}],
            "recommendations": [{"action": "Check the source address.", "rationale": "Separates noise from attack."}]}


def only_tenant_b(world, owner_engine):
    """Leave work for tenant B only, so the scripted client is never asked about anything else."""
    clear_queue(owner_engine, world.tenant_a)
    clear_queue(owner_engine, world.tenant_b)
    set_schedule(owner_engine, world.tenant_b)


def fresh(world, owner_engine):
    only_tenant_b(world, owner_engine)
    return queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b, minutes_ago=OLD)


# ---------------------------------------------------------------- static checks

def test_tool_definitions_match_the_toolbox():
    assert sorted(t["name"] for t in ap.TOOLS) == ToolBox(None, "t", "r", "a").allowed
    for t in ap.TOOLS:
        schema = t["input_schema"]
        assert t["strict"] is True and schema["additionalProperties"] is False
        assert sorted(schema["required"]) == sorted(schema["properties"])


def _objects(schema):
    if isinstance(schema, dict):
        if schema.get("type") == "object":
            yield schema
        for v in schema.values():
            yield from _objects(v)
    elif isinstance(schema, list):
        for v in schema:
            yield from _objects(v)


def test_finding_schema_is_strict_and_uses_only_supported_keywords():
    objs = list(_objects(ap.FINDING_SCHEMA))
    assert len(objs) == 4
    for o in objs:
        assert o["additionalProperties"] is False and sorted(o["required"]) == sorted(o["properties"])
    dumped = json.dumps(ap.FINDING_SCHEMA)
    for unsupported in ("minLength", "maxLength", "minItems", "maxItems", "minimum", "maximum"):
        assert unsupported not in dumped


def test_get_provider_needs_a_key_for_claude():
    assert get_provider("anthropic", Settings(kitsune_provider="anthropic")) is None
    p = get_provider("anthropic", Settings(kitsune_provider="anthropic", anthropic_api_key="sk-test-not-real"))
    assert isinstance(p, ap.AnthropicProvider) and p.model_id == "claude-haiku-5-5" and p.effort == "medium"
    assert "sk-test" not in repr(Settings(anthropic_api_key="sk-test-not-real"))
    assert is_configured("anthropic") and is_configured("mock") and not is_configured("none")


# ---------------------------------------------------------------- runs through the worker

def test_claude_run_uses_tools_and_is_validated_and_audited(world, owner_engine):
    eid = fresh(world, owner_engine)
    client_script = [
        reply("tool_use", tool_use("get_event", event_id=eid)),
        reply("tool_use", tool_use("recent_events_for_asset", asset_id=world.asset_b, hours=24, limit=25),
              tool_use("delete_event", event_id=eid)),             # not an allowed tool
        final(finding(eid)),
    ]
    p = claude(client_script)
    stats = cycle(p)
    assert stats.runs.get("succeeded") == 1

    [run] = runs_for(owner_engine, eid)
    assert run.status == "succeeded" and run.model_provider == "anthropic" and run.model_id == "claude-haiku-5-5"
    assert run.prompt_template_version == ap.PROMPT_TEMPLATE_VERSION
    assert run.output["assessed_severity"] == "high"
    assert [(c["tool"], c["outcome"]) for c in run.tool_calls] == [
        ("get_event", "ok"), ("recent_events_for_asset", "ok"), ("delete_event", "refused")]
    assert queue_state(owner_engine, eid) == ("done", 1)

    reqs = p._client.requests
    assert len(reqs) == 3
    first = reqs[0]
    assert first["model"] == "claude-haiku-5-5" and first["max_tokens"] == 8000
    assert first["output_config"]["effort"] == "medium"
    assert first["output_config"]["format"]["type"] == "json_schema"
    assert first["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert not {"temperature", "top_p", "top_k", "tool_choice", "thinking"} & set(first)
    assert eid in first["messages"][0]["content"]
    # The refused tool comes back to the model as an error, and the thinking block is passed back.
    results = reqs[2]["messages"][-1]["content"]
    assert [r.get("is_error", False) for r in results] == [False, True]
    assert reqs[2]["messages"][-2]["content"][0]["type"] == "thinking"
    # Raw tool output holds event metadata only.
    assert "raw_reference" not in json.dumps(reqs[2]["messages"])

    run_audit = [a for a in audit_actions(owner_engine, run.id) if a.action == "kitsune.run"]
    assert run_audit[0].details["usage"]["requests"] == 3
    assert run_audit[0].details["usage"]["input_tokens"] == 3000


def test_refusal_fails_the_run_and_requeues(world, owner_engine):
    eid = fresh(world, owner_engine)
    p = claude([reply("refusal", stop_details=NS(category="cyber", explanation="x"))])
    cycle(p)
    [run] = runs_for(owner_engine, eid)
    assert run.status == "failed" and "model declined (cyber)" in run.output["errors"][0]
    assert queue_state(owner_engine, eid) == ("pending", 1)


def test_citing_an_unseen_event_is_rejected(world, owner_engine):
    eid = fresh(world, owner_engine)
    cycle(claude([reply("tool_use", tool_use("get_event", event_id=eid)), final(finding(eid, "Z" * 26))]))
    [run] = runs_for(owner_engine, eid)
    assert run.status == "rejected_output" and "never looked at" in run.output["errors"][0]


def test_non_json_answer_and_turn_limit_fail_cleanly(world, owner_engine):
    eid = fresh(world, owner_engine)
    cycle(claude([reply("end_turn", NS(type="text", text="not json"))]))
    eid2 = fresh(world, owner_engine)
    loop = [reply("tool_use", tool_use("get_event", event_id=eid2)) for _ in range(ap.MAX_TURNS)]
    cycle(claude(loop))
    assert "not valid JSON" in runs_for(owner_engine, eid)[0].output["errors"][0]
    assert "no answer after" in runs_for(owner_engine, eid2)[0].output["errors"][0]


# ---------------------------------------------------------------- queue cost controls

def _enqueue(world, eid, severity, rule="60122", window=60, min_severity="medium", category=None, src_ip=None):
    s = make_session()
    try:
        set_db_context(s, tenant_id=world.tenant_b)
        ok = enqueue(s, world.tenant_b, eid, severity, asset_id=world.asset_b, rule_id=rule,
                     category=category, src_ip=src_ip, min_severity=min_severity, window_minutes=window)
        s.commit()
        return ok
    finally:
        s.close()


def test_low_severity_is_not_queued_and_bursts_are_grouped(world, owner_engine):
    clear_queue(owner_engine, world.tenant_b)
    ev = [queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b, enqueue=False, minutes_ago=OLD) for _ in range(4)]
    rule = f"r-{new_id()}"
    assert _enqueue(world, ev[0], "low", rule) is False                 # below the minimum
    assert _enqueue(world, ev[1], "medium", rule) is True               # first of the burst
    assert _enqueue(world, ev[2], "high", rule) is False                # same asset and rule: grouped
    assert _enqueue(world, ev[3], "high", f"other-{rule}") is True      # another rule
    with owner_engine.connect() as c:
        queued = {r[0] for r in c.execute(text("SELECT event_id FROM kitsune_queue WHERE event_id = ANY(:e)"),
                                          {"e": ev})}
    assert queued == {ev[1], ev[3]}


def test_network_alerts_are_grouped_per_source_ip(world, owner_engine):
    # Suricata and firewall alerts all belong to the sensor asset; a second scanner in the same
    # hour must still be analysed, a repeat from the same scanner must not.
    clear_queue(owner_engine, world.tenant_b)
    ev = [queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b, enqueue=False, minutes_ago=OLD) for _ in range(5)]
    rule = f"scan-{new_id()}"
    assert _enqueue(world, ev[0], "high", rule, category="network", src_ip="10.50.30.80") is True
    assert _enqueue(world, ev[1], "high", rule, category="network", src_ip="10.50.30.80") is False   # same scanner
    assert _enqueue(world, ev[2], "high", rule, category="network", src_ip="10.50.30.99") is True    # another scanner
    assert _enqueue(world, ev[3], "high", rule, category="network", src_ip=None) is True             # no source known
    # Other categories keep asset + rule grouping, whatever the source.
    other = f"auth-{new_id()}"
    assert _enqueue(world, ev[4], "high", other, category="authentication", src_ip="10.50.30.80") is True
    with owner_engine.connect() as c:
        keys = dict(c.execute(text("SELECT event_id, group_key FROM kitsune_queue WHERE event_id = ANY(:e)"),
                              {"e": ev}).all())
    assert keys == {ev[0]: f"{world.asset_b}:{rule}:10.50.30.80", ev[2]: f"{world.asset_b}:{rule}:10.50.30.99",
                    ev[3]: f"{world.asset_b}:{rule}", ev[4]: f"{world.asset_b}:{other}"}


def test_claim_skips_low_and_stale_items(world, owner_engine, monkeypatch):
    only_tenant_b(world, owner_engine)
    low = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b, enqueue=False, minutes_ago=OLD)
    old = queue_event(owner_engine, world.tenant_b, world.site_b, world.asset_b, enqueue=False, minutes_ago=OLD)
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO kitsune_queue (id, tenant_id, event_id, priority) VALUES (:i, :t, :e, 3)"),
                  {"i": new_id(), "t": world.tenant_b, "e": low})
        c.execute(text("INSERT INTO kitsune_queue (id, tenant_id, event_id, priority, enqueued_at) "
                       "VALUES (:i, :t, :e, 1, :at)"),
                  {"i": new_id(), "t": world.tenant_b, "e": old, "at": NOON - timedelta(hours=30)})
    monkeypatch.setattr(get_settings(), "kitsune_min_severity", "medium")
    cycle()
    assert queue_state(owner_engine, low).state == "skipped"
    assert queue_state(owner_engine, old).state == "skipped"
    assert runs_for(owner_engine, low) == [] and runs_for(owner_engine, old) == []


def test_daily_run_limit_stops_analysis(world, owner_engine, monkeypatch):
    eid = fresh(world, owner_engine)
    monkeypatch.setattr(get_settings(), "kitsune_daily_run_limit", 0)
    stats = cycle(claude([]))          # the fake client has no script: any request would fail the test
    assert stats.limited == 1 and runs_for(owner_engine, eid) == []
    assert queue_state(owner_engine, eid).state == "pending"


def test_daily_run_limit_counts_only_paid_runs(world, owner_engine, monkeypatch):
    # The mock is not capped, even with a limit of 0 ...
    monkeypatch.setattr(get_settings(), "kitsune_daily_run_limit", 0)
    mock_eid = fresh(world, owner_engine)
    stats = cycle()
    assert stats.limited == 0 and queue_state(owner_engine, mock_eid).state == "done"
    # ... and its runs don't use up Claude's allowance: room for exactly one more paid run.
    with owner_engine.connect() as c:
        paid = c.execute(text("SELECT count(*) FROM kitsune_runs WHERE tenant_id = :t AND model_provider <> 'mock'"),
                         {"t": world.tenant_b}).scalar()
    monkeypatch.setattr(get_settings(), "kitsune_daily_run_limit", paid + 1)
    eid = fresh(world, owner_engine)
    stats = cycle(claude([reply("tool_use", tool_use("get_event", event_id=eid)), final(finding(eid))]))
    assert stats.runs.get("succeeded") == 1 and stats.limited == 0


@pytest.mark.parametrize("bad_input", ["not-an-object", None])
def test_malformed_tool_input_is_refused_not_crashing(world, owner_engine, bad_input):
    eid = fresh(world, owner_engine)
    block = NS(type="tool_use", id="tu_bad", name="get_event", input=bad_input)
    cycle(claude([reply("tool_use", block), reply("tool_use", tool_use("get_event", event_id=eid)),
                  final(finding(eid))]))
    [run] = runs_for(owner_engine, eid)
    assert run.status == "succeeded"
    assert [c["outcome"] for c in run.tool_calls] == ["refused", "ok"]
