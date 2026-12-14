"""KITSUNE plan step 3: per-asset baselines raise anomaly events, deterministically."""
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from app.anomaly.baselines import evaluate_volume, hourly_series, is_internal, percentile95, run_once
from app.db import make_session

NOW = datetime.now(UTC).replace(minute=30, second=0, microsecond=0)


def test_percentile95():
    assert percentile95([]) == 0
    assert percentile95([0] * 19 + [50]) == 0          # one spike in 20 hours is not "usual"
    assert percentile95([0] * 18 + [7, 50]) == 7
    assert percentile95(list(range(1, 101))) == 95


def test_hourly_series_fills_quiet_hours_with_zero():
    start = datetime(2026, 12, 14, 9, 20, tzinfo=UTC)   # partial first hour is skipped
    end = datetime(2026, 12, 14, 13, 0, tzinfo=UTC)
    counts = {datetime(2026, 12, 14, 11, tzinfo=UTC): 4}
    assert hourly_series(counts, start, end) == [0, 4, 0]


@pytest.mark.parametrize("category,count,history,expected", [
    ("authentication", 19, [0] * 48, None),                      # under the floor
    ("authentication", 25, [0] * 48, ("medium", 0)),
    ("authentication", 25, [10] * 48, None),                     # within 3x the usual peak
    ("authentication", 31, [10] * 48, ("medium", 10)),
    ("authentication", 120, [2] * 48, ("high", 2)),              # >10x the peak and >=2x the floor
    ("integrity", 49, [0] * 48, None),
    ("integrity", 700, [3] * 48, ("high", 3)),
    ("network", 120, [2] * 48, ("medium", 2)),                   # only auth/integrity go high
    ("vulnerability", 500, [0] * 48, None),                      # not baselined
    ("platform", 500, [0] * 48, None),
])
def test_evaluate_volume(category, count, history, expected):
    found = evaluate_volume(category, count, history)
    assert (None if found is None else (found.severity, found.usual_peak)) == expected


def _asset(c, tenant, site, asset_id, hostname, first_seen):
    c.execute(text("INSERT INTO assets (id, tenant_id, site_id, asset_type, hostname, first_seen) "
                   "VALUES (:id, :t, :s, 'server', :h, :fs)"),
              {"id": asset_id, "t": tenant, "s": site, "h": hostname, "fs": first_seen})


def _events(c, tenant, site, asset, start, step_minutes, n, src_ip, category="authentication"):
    c.execute(text(
        "INSERT INTO security_events (event_id, tenant_id, site_id, asset_id, source_type, source_id, "
        "event_time, category, severity, src_ip, rule_id, raw_reference, dedup_key) "
        "SELECT upper(left(md5(random()::text || g), 26)), :t, :s, :a, 'wazuh', 'ehs-soc-01', "
        "       :start + make_interval(mins => g * :step), :cat, 'low', cast(:ip as inet), '60122', 'ref', "
        "       'anomtest-' || md5(random()::text || g) "
        "FROM generate_series(0, :n - 1) AS g"),
        {"t": tenant, "s": site, "a": asset, "start": start, "step": step_minutes, "n": n,
         "cat": category, "ip": src_ip})


def test_baselines_raise_anomalies_once_and_per_tenant(world, owner_engine):
    a_old, b_new = "01JANOMALYASSETA000000000A", "01JANOMALYASSETB000000000B"
    with owner_engine.begin() as c:
        _asset(c, world.tenant_a, world.site_a, a_old, "anomaly-a", NOW - timedelta(days=10))
        _asset(c, world.tenant_b, world.site_b, b_new, "anomaly-b", NOW - timedelta(hours=2))
        # A: two logons an hour from an internal address for the past 3 days ...
        _events(c, world.tenant_a, world.site_a, a_old, NOW - timedelta(hours=73), 30, 144, "10.0.0.5")
        # ... then 30 in the last hour from an external address it has never seen.
        _events(c, world.tenant_a, world.site_a, a_old, NOW - timedelta(minutes=59), 1, 30, "203.0.113.50")
        # B: a burst on a brand-new asset (still warming up) must raise nothing, and must
        # not count towards A.
        _events(c, world.tenant_b, world.site_b, b_new, NOW - timedelta(minutes=50), 1, 40, "203.0.113.50")

    s = make_session()
    try:
        first = run_once(s, now=NOW)
        s.commit()
        again = run_once(s, now=NOW + timedelta(minutes=5))
        s.commit()
    finally:
        s.close()

    assert first.found == {"volume": 1, "new_logon_source": 1}
    assert again.found == {}
    with owner_engine.connect() as c:
        rows = c.execute(text(
            "SELECT tenant_id, rule_id, category, severity, host(src_ip) AS ip, title FROM security_events "
            "WHERE asset_id IN (:a, :b) AND source_type = 'platform' ORDER BY rule_id"),
            {"a": a_old, "b": b_new}).all()
        queued = c.execute(text(
            "SELECT count(*) FROM kitsune_queue q JOIN security_events e USING (tenant_id, event_id) "
            "WHERE e.asset_id = :a AND e.source_type = 'platform'"), {"a": a_old}).scalar()
    assert [(r.tenant_id, r.rule_id, r.category, r.severity, r.ip) for r in rows] == [
        (world.tenant_a, "ehs-anomaly-new-logon-source", "authentication", "medium", "203.0.113.50"),
        (world.tenant_a, "ehs-anomaly-volume", "authentication", "medium", None),
    ]
    assert "30 in the last hour" in rows[1].title and "usually up to 2" in rows[1].title
    assert queued == 2


@pytest.mark.parametrize("ip,internal", [
    ("10.50.10.7", True), ("192.168.189.142", True), ("172.20.1.1", True), ("100.64.0.1", True),
    ("203.0.113.50", False), ("94.102.234.146", False), ("fd00::1", True), ("2001:db8::1", False),
])
def test_is_internal(ip, internal):
    assert is_internal(ip) is internal
