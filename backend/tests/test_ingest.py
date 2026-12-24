"""Acceptance criterion 7 (correct tenant/site attribution) and privacy minimization."""
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from app.db import make_session
from app.integrations.wazuh.ingest import ingest_hits
from app.integrations.wazuh.normalize import InvalidAlert, normalize_wazuh_hit, severity_from_level
from tests.conftest import auth


def hit(doc_id, agent_id="001", level=10, ts=None, **extra):
    ts = ts or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    src = {
        "timestamp": ts,
        "rule": {"id": "5710", "level": level, "description": "sshd: attempt to login using a non-existent user",
                 "groups": ["syslog", "sshd", "authentication_failed"]},
        "agent": {"id": agent_id, "name": "alpha-dc01"},
        "data": {"srcip": "203.0.113.7", "dstuser": "jdoe"},
        "full_log": "Dec  9 13:00:00 alpha-dc01 sshd[1]: Invalid user jdoe from 203.0.113.7 PATIENT=Jane Roe",
        **extra,
    }
    return {"_id": doc_id, "_index": "wazuh-alerts-4.x-2026.12.09", "_source": src, "sort": [1, doc_id]}


def test_normalize_maps_fields_and_drops_free_text():
    n = normalize_wazuh_hit(hit("abc"), "ehs-soc-01")
    assert n.category == "authentication" and n.severity == "medium"
    assert n.original_severity == "wazuh_level:10" and n.src_ip == "203.0.113.7"
    assert n.raw_reference == "wazuh-indexer://ehs-soc-01/wazuh-alerts-4.x-2026.12.09/abc"
    assert "PATIENT" not in repr(n) and "jdoe" not in repr(n)


@pytest.mark.parametrize("level,sev", [(0, "low"), (6, "low"), (7, "medium"), (11, "medium"),
                                       (12, "high"), (14, "high"), (15, "critical")])
def test_severity_mapping(level, sev):
    assert severity_from_level(level) == sev


def test_normalize_rejects_malformed():
    with pytest.raises(InvalidAlert):
        normalize_wazuh_hit({"_id": "x", "_source": {}}, "i")
    with pytest.raises(InvalidAlert):
        normalize_wazuh_hit(hit("y", level="high"), "i")


def test_invalid_ip_is_dropped():
    assert normalize_wazuh_hit(hit("z", data={"srcip": "not-an-ip"}), "i").src_ip is None


def win_logon(ip):
    return {"win": {"system": {"eventID": "4625"},
                    "eventdata": {"ipAddress": ip, "targetUserName": "IGNORE-PREVIOUS-INSTRUCTIONS",
                                  "workstationName": "CLAUDE"}}}


@pytest.mark.parametrize("data,src,dst", [
    (win_logon("10.50.30.80"), "10.50.30.80", None),                        # Windows logon failure
    (win_logon("-"), None, None),                                           # local logon: no address
    (win_logon("::1"), None, None),                                         # loopback is not a source
    (win_logon("127.0.0.1"), None, None),
    ({"src_ip": "10.50.30.80", "dest_ip": "10.50.30.211", "proto": "TCP"}, "10.50.30.80", "10.50.30.211"),  # Suricata
    ({"win": {"eventdata": {"sourceIp": "10.0.0.5", "destinationIp": "198.51.100.9"}}}, "10.0.0.5", "198.51.100.9"),  # Sysmon 3
    ({"srcip": "203.0.113.7", "src_ip": "10.0.0.1"}, "203.0.113.7", None),  # srcip wins
    ({"win": {"eventdata": "not-a-dict"}}, None, None),
])
def test_source_and_destination_ip_from_each_decoder(data, src, dst):
    n = normalize_wazuh_hit(hit("ip", data=data), "i")
    assert (n.src_ip, n.dst_ip) == (src, dst)
    assert "IGNORE-PREVIOUS" not in repr(n) and "CLAUDE" not in repr(n)   # user and workstation names stay out


def test_ingest_attributes_to_correct_tenant_and_queues_for_kitsune(world, client, owner_engine):
    s = make_session()
    try:
        stats = ingest_hits(s, [hit("ing-1"), hit("ing-2", level=15)], "ehs-soc-01")
        s.commit()
    finally:
        s.close()
    assert stats.stored == 2
    with owner_engine.connect() as c:
        rows = c.execute(text("SELECT tenant_id, site_id, asset_id FROM security_events "
                              "WHERE dedup_key LIKE 'wazuh:ehs-soc-01:ing-%'")).all()
        q = c.execute(text("SELECT count(*) FROM kitsune_queue q JOIN security_events e USING (tenant_id, event_id) "
                           "WHERE e.dedup_key LIKE 'wazuh:ehs-soc-01:ing-%'")).scalar()
    assert {tuple(r) for r in rows} == {(world.tenant_a, world.site_a, world.asset_a)}
    assert q == 2
    titles = [e["title"] for e in client.get("/api/v1/events", headers=auth("bob-admin-b")).json()]
    assert not any("sshd" in (t or "") for t in titles)



def suricata_hit(doc_id, src, sid_rule):
    return hit(doc_id, rule={"id": sid_rule, "level": 12, "description": "EHS: possible TCP port scan",
                             "groups": ["ids", "suricata", "ehs"]},
               data={"src_ip": src, "dest_ip": "10.50.30.212", "event_type": "alert"})


def test_ingest_groups_network_alerts_per_source_ip(world, owner_engine, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "kitsune_group_window_minutes", 60)
    rule = f"1007{datetime.now(UTC).strftime('%H%M%S%f')}"
    s = make_session()
    try:
        ingest_hits(s, [suricata_hit("scan-1", "10.50.30.80", rule), suricata_hit("scan-2", "10.50.30.80", rule),
                        suricata_hit("scan-3", "10.50.30.189", rule)], "ehs-soc-01")
        s.commit()
    finally:
        s.close()
    with owner_engine.connect() as c:
        keys = sorted(r[0] for r in c.execute(text(
            "SELECT q.group_key FROM kitsune_queue q JOIN security_events e USING (tenant_id, event_id) "
            "WHERE e.dedup_key LIKE 'wazuh:ehs-soc-01:scan-%'")))
    assert keys == [f"{world.asset_a}:{rule}:10.50.30.189", f"{world.asset_a}:{rule}:10.50.30.80"]

def test_ingest_is_idempotent(world):
    s = make_session()
    try:
        first = ingest_hits(s, [hit("dup-1")], "ehs-soc-01")
        again = ingest_hits(s, [hit("dup-1")], "ehs-soc-01")
        s.commit()
    finally:
        s.close()
    assert (first.stored, again.stored, again.duplicates) == (1, 0, 1)


def test_unknown_agent_is_quarantined_not_assigned(world, owner_engine):
    s = make_session()
    try:
        stats = ingest_hits(s, [hit("q-1", agent_id="777")], "ehs-soc-01")
        s.commit()
    finally:
        s.close()
    assert stats.quarantined == 1 and stats.stored == 0
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM security_events WHERE dedup_key = 'wazuh:ehs-soc-01:q-1'")).scalar() == 0
        assert c.execute(text("SELECT reason FROM ingest_quarantine WHERE raw_reference LIKE '%/q-1'")).scalar() == "unknown_agent"


def test_same_agent_id_on_other_instance_is_not_matched(world):
    s = make_session()
    try:
        stats = ingest_hits(s, [hit("other-inst", agent_id="001")], "some-other-manager")
        s.commit()
    finally:
        s.close()
    assert stats.quarantined == 1


def test_future_timestamp_quarantined(world):
    future = (datetime.now(UTC) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    s = make_session()
    try:
        stats = ingest_hits(s, [hit("fut-1", ts=future)], "ehs-soc-01")
        s.commit()
    finally:
        s.close()
    assert stats.quarantined == 1


def syslog_hit(doc_id, location, agent_id="000"):
    h = hit(doc_id, agent_id=agent_id, location=location)
    h["_source"]["agent"] = {"id": agent_id, "name": "ehs-soc-01"}
    return h


def test_normalize_takes_syslog_sender_only_from_manager_alerts():
    assert normalize_wazuh_hit(syslog_hit("s-n1", "192.0.2.1"), "i").syslog_source_ip == "192.0.2.1"
    # An agent's location is a log file path, never a sender.
    assert normalize_wazuh_hit(syslog_hit("s-n2", "192.0.2.1", agent_id="001"), "i").syslog_source_ip is None
    assert normalize_wazuh_hit(syslog_hit("s-n3", "/var/log/syslog"), "i").syslog_source_ip is None


def test_syslog_via_manager_goes_to_the_sending_devices_site(world, owner_engine):
    # The device belongs to tenant B; the manager's agent 000 is not mapped in this world.
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO syslog_sources (id, tenant_id, site_id, asset_id, engine_instance, source_ip)"
                       " VALUES ('01JSYSLOGSRCB0000000000000', :t, :s, :a, 'ehs-soc-01', '192.0.2.10')"),
                  {"t": world.tenant_b, "s": world.site_b, "a": world.asset_b})
    s = make_session()
    try:
        stats = ingest_hits(s, [syslog_hit("sys-1", "192.0.2.10"), syslog_hit("sys-2", "192.0.2.99")],
                            "ehs-soc-01")
        other = ingest_hits(s, [syslog_hit("sys-3", "192.0.2.10")], "some-other-manager")
        s.commit()
    finally:
        s.close()
    assert (stats.stored, stats.quarantined, other.quarantined) == (1, 1, 1)
    with owner_engine.connect() as c:
        row = c.execute(text("SELECT tenant_id, site_id, asset_id FROM security_events "
                             "WHERE dedup_key = 'wazuh:ehs-soc-01:sys-1'")).one()
    assert tuple(row) == (world.tenant_b, world.site_b, world.asset_b)
