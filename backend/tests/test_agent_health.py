"""Acceptance criterion 6: agent outages generate alerts."""
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import text

from app.config import Settings
from app.db import make_session
from app.health.agents import AgentRow, evaluate, run_once
from app.ids import new_id
from app.integrations.wazuh.client import AgentKeepalive, WazuhApiClient, WazuhError, parse_keepalive
from tests.conftest import auth

OFFLINE = timedelta(minutes=10)
NEVER = timedelta(hours=1)
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def row(status="active", seen: timedelta | None = timedelta(seconds=30), enrolled=timedelta(days=1)):
    return AgentRow(agent_id="A", tenant_id="T", site_id="S", asset_id="X", status=status,
                    last_seen_at=None if seen is None else NOW - seen, enrolled_at=NOW - enrolled,
                    criticality="normal")


@pytest.mark.parametrize("r,expected", [
    (row("active", timedelta(minutes=2)), None),
    (row("active", timedelta(minutes=11)), ("offline", "disconnected")),
    (row("enrolled", timedelta(minutes=11)), ("offline", "disconnected")),
    (row("disconnected", timedelta(minutes=30)), None),            # already alerted
    (row("disconnected", timedelta(minutes=1)), ("recovered", "active")),
    (row("enrolled", timedelta(minutes=1)), ("first_contact", "active")),
    (row("enrolled", None, enrolled=timedelta(minutes=20)), None),  # still within grace
    (row("enrolled", None, enrolled=timedelta(hours=2)), ("never_connected", "disconnected")),
    (row("revoked", timedelta(days=3)), None),
])
def test_evaluate(r, expected):
    c = evaluate(r, NOW, OFFLINE, NEVER)
    assert (None if c is None else (c.kind, c.new_status)) == expected


@pytest.mark.parametrize("value,expected", [
    ("2026-12-10T11:59:50+00:00", datetime(2026, 12, 10, 11, 59, 50, tzinfo=UTC)),
    ("2026-12-10T11:59:50Z", datetime(2026, 12, 10, 11, 59, 50, tzinfo=UTC)),
    ("9999-12-31T23:59:59+00:00", None),   # the manager's own placeholder
    (None, None),
    ("", None),
    ("garbage", None),
])
def test_parse_keepalive(value, expected):
    assert parse_keepalive(value, now=NOW) == expected


# ---------------------------------------------------------------- against PostgreSQL

class FakeStatusSource:
    def __init__(self, instance):
        self.instance_name = instance
        self.keepalives: list[AgentKeepalive] = []
        self.down = False

    def list_agent_keepalives(self):
        if self.down:
            raise WazuhError("connection refused")
        return list(self.keepalives)


def make_agent(owner_engine, world, *, instance, engine_id, criticality="normal", status="enrolled",
               enrolled_ago=timedelta(minutes=1), tenant="a"):
    tenant_id, site_id = (world.tenant_a, world.site_a) if tenant == "a" else (world.tenant_b, world.site_b)
    asset_id, agent_id = new_id(), new_id()
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO assets (id, tenant_id, site_id, asset_type, hostname, criticality) "
                       "VALUES (:id, :t, :s, 'server', :h, :c)"),
                  {"id": asset_id, "t": tenant_id, "s": site_id, "h": f"host-{engine_id}", "c": criticality})
        c.execute(text("INSERT INTO agents (id, tenant_id, site_id, asset_id, engine_instance, engine_agent_id, "
                       "status, enrolled_at) VALUES (:id, :t, :s, :a, :i, :e, :st, now() - :ago)"),
                  {"id": agent_id, "t": tenant_id, "s": site_id, "a": asset_id, "i": instance, "e": engine_id,
                   "st": status, "ago": enrolled_ago})
    return agent_id, asset_id, tenant_id


def cycle(source, now=None):
    s = make_session()
    try:
        stats = run_once(s, source, offline_after=OFFLINE, never_connected_after=NEVER, now=now)
        s.commit()
        return stats
    finally:
        s.close()


def agent_state(owner_engine, agent_id):
    with owner_engine.connect() as c:
        return c.execute(text("SELECT a.status, a.last_seen_at, s.last_seen FROM agents a "
                              "JOIN assets s ON s.id = a.asset_id WHERE a.id = :id"), {"id": agent_id}).one()


def events_for(owner_engine, asset_id):
    with owner_engine.connect() as c:
        return c.execute(text("SELECT tenant_id, severity, rule_id, source_type, category, title "
                              "FROM security_events WHERE asset_id = :a ORDER BY ingest_time, event_id"),
                         {"a": asset_id}).all()


def test_outage_and_recovery_raise_one_event_each(world, owner_engine):
    agent_id, asset_id, tenant_id = make_agent(owner_engine, world, instance="hc-1", engine_id="201",
                                               criticality="high")
    src = FakeStatusSource("hc-1")
    real_now = datetime.now(UTC)

    # First keep-alive: agent becomes active, last seen is recorded, no alert.
    src.keepalives = [AgentKeepalive("201", real_now - timedelta(seconds=30), "v4.14.11")]
    stats = cycle(src)
    assert stats.changes == {"first_contact": 1}
    st = agent_state(owner_engine, agent_id)
    assert st.status == "active" and st.last_seen_at is not None and st.last_seen == st.last_seen_at
    assert events_for(owner_engine, asset_id) == []

    # Twenty minutes of silence: one high-severity platform event (asset criticality high).
    src.keepalives = []
    later = real_now + timedelta(minutes=20)
    assert cycle(src, now=later).changes == {"offline": 1}
    assert cycle(src, now=later + timedelta(minutes=5)).changes == {}  # no repeat while still down
    evs = events_for(owner_engine, asset_id)
    assert len(evs) == 1
    assert evs[0].tenant_id == tenant_id and evs[0].severity == "high"
    assert (evs[0].rule_id, evs[0].source_type, evs[0].category) == ("ehs-agent-offline", "platform", "platform")
    assert agent_state(owner_engine, agent_id).status == "disconnected"

    # Keep-alives resume: one low-severity recovery event.
    src.keepalives = [AgentKeepalive("201", datetime.now(UTC), "v4.14.11")]
    assert cycle(src, now=datetime.now(UTC) + timedelta(minutes=1)).changes == {"recovered": 1}
    evs = events_for(owner_engine, asset_id)
    assert [e.rule_id for e in evs] == ["ehs-agent-offline", "ehs-agent-recovered"]
    assert evs[1].severity == "low"
    assert agent_state(owner_engine, agent_id).status == "active"

    with owner_engine.connect() as c:
        changes = c.execute(text("SELECT details->>'reason' FROM audit_records WHERE target_id = :a "
                                 "AND action = 'agent.status_change' ORDER BY occurred_at, id"),
                            {"a": agent_id}).scalars().all()
    assert changes == ["first_contact", "offline", "recovered"]


def test_unreachable_manager_changes_nothing(world, owner_engine):
    agent_id, asset_id, _ = make_agent(owner_engine, world, instance="hc-2", engine_id="301", status="active")
    with owner_engine.begin() as c:
        c.execute(text("UPDATE agents SET last_seen_at = now() - interval '2 hours' WHERE id = :id"), {"id": agent_id})
    src = FakeStatusSource("hc-2")
    src.down = True
    stats = cycle(src)
    assert stats.manager_reachable is False and stats.changes == {}
    assert agent_state(owner_engine, agent_id).status == "active"
    assert events_for(owner_engine, asset_id) == []


def test_never_connected_agent_is_reported(world, owner_engine):
    agent_id, asset_id, _ = make_agent(owner_engine, world, instance="hc-3", engine_id="401",
                                       enrolled_ago=timedelta(hours=2), tenant="b")
    assert cycle(FakeStatusSource("hc-3")).changes == {"never_connected": 1}
    evs = events_for(owner_engine, asset_id)
    assert [(e.rule_id, e.severity, e.tenant_id) for e in evs] == [("ehs-agent-never-connected", "medium", world.tenant_b)]


def test_keepalive_cannot_move_last_seen_backwards_or_into_the_future(world, owner_engine):
    agent_id, _, _ = make_agent(owner_engine, world, instance="hc-4", engine_id="501")
    src = FakeStatusSource("hc-4")
    src.keepalives = [AgentKeepalive("501", datetime.now(UTC) + timedelta(hours=5), None)]
    cycle(src)
    seen = agent_state(owner_engine, agent_id).last_seen_at
    assert seen <= datetime.now(UTC) + timedelta(seconds=5)
    src.keepalives = [AgentKeepalive("501", datetime.now(UTC) - timedelta(days=1), None)]
    cycle(src)
    assert agent_state(owner_engine, agent_id).last_seen_at == seen


def test_assets_api_reports_agent_status_per_tenant(client, world, owner_engine):
    agent_id, asset_id, _ = make_agent(owner_engine, world, instance="hc-5", engine_id="601", status="disconnected")
    rows = client.get("/api/v1/assets", headers=auth("alice-admin-a")).json()
    assert {r["id"]: r["agent_status"] for r in rows}[asset_id] == "disconnected"
    assert client.get(f"/api/v1/assets/{asset_id}", headers=auth("alice-admin-a")).json()["agent_status"] == "disconnected"
    # Tenant B can't see it at all.
    assert client.get(f"/api/v1/assets/{asset_id}", headers=auth("bob-admin-b")).status_code == 404


def test_wazuh_client_pages_through_agents_and_reports_the_manager_as_seen_now():
    pages = {
        0: {"affected_items": [{"id": "000", "lastKeepAlive": "9999-12-31T23:59:59+00:00"},
                               {"id": "001", "lastKeepAlive": "2026-12-10T11:59:00+00:00", "version": "Wazuh v4.14.11"}],
            "total_affected_items": 3},
        2: {"affected_items": [{"id": "002", "status": "never_connected"}], "total_affected_items": 3},
    }

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "t"}})
        assert req.headers["Authorization"] == "Bearer t"
        return httpx.Response(200, json={"error": 0, "data": pages[int(req.url.params["offset"])]})

    c = WazuhApiClient(Settings(wazuh_api_user="u", wazuh_api_password="p"))
    c._http = httpx.Client(base_url="https://wazuh.test", transport=httpx.MockTransport(handler))
    before = datetime.now(UTC)
    got = c.list_agent_keepalives(page_size=2)
    # The manager's far-future placeholder is replaced by "now": its API just answered.
    assert [(k.engine_agent_id, k.last_keepalive is not None) for k in got] == [
        ("000", True), ("001", True), ("002", False)]
    assert got[0].last_keepalive >= before


def test_wazuh_client_lists_agents_with_groups_and_os():
    page = {"affected_items": [
        {"id": "000", "name": "ehs-soc-01", "os": {"name": "Ubuntu", "version": "24.04"}, "version": "Wazuh v4.14.11"},
        {"id": "004", "name": "SectraSBKMON", "group": ["cloud-production"],
         "os": {"name": "Microsoft Windows Server 2022", "version": "10.0.20348"}},
        {"id": "005", "name": "never-seen", "group": ["default", "cloud-production"]},
    ], "total_affected_items": 3}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "t"}})
        assert "group" in req.url.params["select"]
        return httpx.Response(200, json={"error": 0, "data": page})

    c = WazuhApiClient(Settings(wazuh_api_user="u", wazuh_api_password="p"))
    c._http = httpx.Client(base_url="https://wazuh.test", transport=httpx.MockTransport(handler))
    got = {a.engine_agent_id: a for a in c.list_agents()}
    assert got["000"].groups == [] and got["000"].os_name == "Ubuntu"
    assert got["004"].groups == ["cloud-production"] and got["004"].os_version == "10.0.20348"
    assert got["005"].groups == ["default", "cloud-production"] and got["005"].os_name is None


def test_wazuh_client_failure_is_a_wazuh_error():
    def handler(req):
        raise httpx.ConnectError("refused")
    c = WazuhApiClient(Settings(wazuh_api_user="u", wazuh_api_password="p"))
    c._http = httpx.Client(base_url="https://wazuh.test", transport=httpx.MockTransport(handler))
    with pytest.raises(WazuhError):
        c.list_agent_keepalives()
