"""Anomaly detection against per-asset baselines (KITSUNE plan, step 3).

Deterministic statistics, no model: detection never depends on KITSUNE (ADR-0006, point 1).
What it finds is written as a platform event and queued for KITSUNE triage like any other
event.

Two detectors, both per asset and per tenant (every query runs in the tenant's RLS context):

* **Volume.** Events of one category in the last 60 minutes against the asset's own hourly
  counts over the previous 7 days. Anomalous when the count is at least the category's
  floor and more than 3x the usual peak (95th percentile of the hourly counts, quiet hours
  included). One anomaly per asset, category and hour at most.
* **New logon source.** An authentication event from a source IP the asset has not seen in
  the previous 30 days. One anomaly per asset, IP and day at most.

Both need history: an asset is evaluated only once it has been monitored for 48 hours
(volume) or 7 days (new source), counted from `assets.first_seen`. Before that a new
asset would look anomalous all the time.

Only event metadata is read (category, time, asset, source IP): no payloads.
"""
import ipaddress
import logging
import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.db import set_db_context
from app.ids import new_id, utcnow
from app.models import KitsuneQueueItem, SecurityEvent

log = logging.getLogger("ehs.anomaly")

SOURCE_ID = "anomaly-baselines"
WINDOW = timedelta(hours=1)
HISTORY = timedelta(days=7)
VOLUME_WARMUP = timedelta(hours=48)
NEW_SOURCE_LOOKBACK = timedelta(days=30)
NEW_SOURCE_WARMUP = timedelta(days=7)
PEAK_FACTOR = 3
# Minimum events in the window before a volume anomaly is raised, per category. Categories
# not listed (vulnerability: driven by scans; platform: our own events) are not baselined.
VOLUME_FLOOR = {"authentication": 20, "integrity": 50, "network": 20, "process": 10, "other": 30}
PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class VolumeAnomaly:
    category: str
    count: int
    usual_peak: int
    severity: str


@dataclass
class AnomalyStats:
    tenants: int = 0
    assets: int = 0
    found: dict[str, int] = field(default_factory=dict)


def percentile95(values: list[int]) -> int:
    """Nearest-rank 95th percentile; 0 for no values."""
    if not values:
        return 0
    s = sorted(values)
    return s[max(0, math.ceil(0.95 * len(s)) - 1)]


def hourly_series(counts: dict[datetime, int], start: datetime, end: datetime) -> list[int]:
    """Counts for every whole hour in [start, end), zeros included."""
    h = start.replace(minute=0, second=0, microsecond=0)
    if h < start:
        h += timedelta(hours=1)
    out = []
    while h + timedelta(hours=1) <= end:
        out.append(counts.get(h, 0))
        h += timedelta(hours=1)
    return out


def evaluate_volume(category: str, count: int, history: list[int]) -> VolumeAnomaly | None:
    """Pure decision for one asset and category."""
    floor = VOLUME_FLOOR.get(category)
    if floor is None or count < floor:
        return None
    peak = percentile95(history)
    if count <= PEAK_FACTOR * peak:
        return None
    high = category in ("authentication", "integrity") and count > 10 * max(peak, 1) and count >= 2 * floor
    return VolumeAnomaly(category, count, peak, "high" if high else "medium")


# Internal = addresses that can only come from inside an organisation's networks. Python's
# is_private also covers documentation ranges, which are not internal.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")]


def is_internal(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in _INTERNAL_NETS)


def _insert_event(session: Session, tenant_id: str, ev: dict, stats: AnomalyStats, kind: str) -> None:
    res = session.execute(
        pg_insert(SecurityEvent.__table__).values(**ev)
        .on_conflict_do_nothing(index_elements=["tenant_id", "dedup_key"])
        .returning(SecurityEvent.__table__.c.event_id))
    row = res.first()
    if row is None:  # already raised for this hour/day
        return
    session.add(KitsuneQueueItem(tenant_id=tenant_id, event_id=row[0], priority=PRIORITY[ev["severity"]]))
    session.flush()
    stats.found[kind] = stats.found.get(kind, 0) + 1


def _event(tenant_id: str, site_id: str, asset_id: str, now: datetime, category: str, severity: str,
           rule: str, title: str, key: str, src_ip: str | None = None) -> dict:
    return dict(
        event_id=new_id(), tenant_id=tenant_id, site_id=site_id, asset_id=asset_id,
        source_type="platform", source_id=SOURCE_ID, event_time=now, category=category,
        severity=severity, original_severity=None, src_ip=src_ip, dst_ip=None, rule_id=rule,
        title=title[:300], raw_reference=f"ehs-platform://anomaly/{asset_id}", dedup_key=key,
        schema_version="1.0",
    )


def _tenant_cycle(session: Session, tenant_id: str, now: datetime, stats: AnomalyStats) -> None:
    win_start = now - WINDOW
    hist_start = win_start - HISTORY
    assets = session.execute(text(
        "SELECT id, site_id, first_seen FROM assets WHERE tenant_id = :t AND status = 'active'"),
        {"t": tenant_id}).all()
    stats.assets += len(assets)
    if not assets:
        return
    by_asset = {a.id: a for a in assets}
    # Our own platform events (agent health, anomalies) are not counted.
    own = "source_type <> 'platform'"

    hourly: dict[tuple[str, str], dict[datetime, int]] = defaultdict(dict)
    for r in session.execute(text(
            f"SELECT asset_id, category, date_trunc('hour', event_time) AS h, count(*) AS n "
            f"FROM security_events WHERE tenant_id = :t AND asset_id IS NOT NULL AND {own} "
            f"AND event_time >= :hs AND event_time < :ws GROUP BY 1, 2, 3"),
            {"t": tenant_id, "hs": hist_start, "ws": win_start}):
        hourly[(r.asset_id, r.category)][r.h] = r.n
    current = session.execute(text(
        f"SELECT asset_id, category, count(*) AS n FROM security_events "
        f"WHERE tenant_id = :t AND asset_id IS NOT NULL AND {own} "
        f"AND event_time >= :ws AND event_time < :now GROUP BY 1, 2"),
        {"t": tenant_id, "ws": win_start, "now": now}).all()

    hour_key = now.strftime("%Y%m%dT%H")
    for r in current:
        a = by_asset.get(r.asset_id)
        if a is None or now - a.first_seen < VOLUME_WARMUP:
            continue
        history = hourly_series(hourly.get((r.asset_id, r.category), {}), max(hist_start, a.first_seen), win_start)
        found = evaluate_volume(r.category, r.n, history)
        if found is None:
            continue
        title = (f"Unusual number of {found.category} events: {found.count} in the last hour "
                 f"(usually up to {found.usual_peak} per hour)")
        _insert_event(session, tenant_id, _event(
            tenant_id, a.site_id, a.id, now, found.category, found.severity, "ehs-anomaly-volume", title,
            f"anomaly:volume:{a.id}:{found.category}:{hour_key}"), stats, "volume")

    day_key = now.strftime("%Y%m%d")
    new_sources = session.execute(text(
        f"SELECT e.asset_id, host(e.src_ip) AS ip, count(*) AS n FROM security_events e "
        f"WHERE e.tenant_id = :t AND e.category = 'authentication' AND e.src_ip IS NOT NULL "
        f"AND e.asset_id IS NOT NULL AND {own} AND e.event_time >= :ws AND e.event_time < :now "
        f"AND NOT EXISTS (SELECT 1 FROM security_events p WHERE p.tenant_id = e.tenant_id "
        f"  AND p.asset_id = e.asset_id AND p.src_ip = e.src_ip AND p.category = 'authentication' "
        f"  AND p.event_time >= :ls AND p.event_time < :ws) "
        f"GROUP BY 1, 2"),
        {"t": tenant_id, "ws": win_start, "now": now, "ls": win_start - NEW_SOURCE_LOOKBACK}).all()
    for r in new_sources:
        a = by_asset.get(r.asset_id)
        if a is None or now - a.first_seen < NEW_SOURCE_WARMUP:
            continue
        external = not is_internal(r.ip)
        title = (f"Logon activity from a source not seen in the last 30 days "
                 f"({'external' if external else 'internal'} address, {r.n} events in the last hour)")
        _insert_event(session, tenant_id, _event(
            tenant_id, a.site_id, a.id, now, "authentication", "medium" if external else "low",
            "ehs-anomaly-new-logon-source", title, f"anomaly:new-source:{a.id}:{r.ip}:{day_key}",
            src_ip=r.ip), stats, "new_logon_source")


def run_once(session: Session, now: datetime | None = None) -> AnomalyStats:
    """One pass over all active tenants. The caller commits."""
    now = now or utcnow()
    stats = AnomalyStats()
    set_db_context(session)
    tenants = [r[0] for r in session.execute(text("SELECT tenant_id FROM ehs_tenants_for_anomaly()"))]
    for tenant_id in tenants:
        set_db_context(session, tenant_id=tenant_id)
        _tenant_cycle(session, tenant_id, now, stats)
        stats.tenants += 1
    set_db_context(session)
    return stats
