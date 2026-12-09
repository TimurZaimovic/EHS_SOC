"""KITSUNE operating schedule and status.

KITSUNE works in defined analysis windows and takes scheduled breaks. It is never
reported as actively analysing while paused, on a break, or unhealthy. Deterministic
detection and alerting do not depend on any of this.
"""
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from enum import StrEnum
from zoneinfo import ZoneInfo


class KitsuneState(StrEnum):
    ACTIVE = "active_analysis"
    BREAK = "scheduled_break"
    PAUSED = "paused"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


class ProviderHealth(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"      # e.g. rate-limited, elevated errors
    DOWN = "down"              # no successful call recently / not configured


@dataclass(frozen=True)
class Window:
    days: frozenset[int]  # 0 = Monday ... 6 = Sunday (local time)
    start: time
    end: time

    @classmethod
    def parse(cls, raw: dict) -> "Window":
        days = frozenset(int(d) for d in raw["days"])
        if not days or not days <= set(range(7)):
            raise ValueError("days must be a non-empty subset of 0..6")
        start, end = time.fromisoformat(raw["start"]), time.fromisoformat(raw["end"])
        if end <= start:
            raise ValueError("window end must be after start (split overnight windows in two)")
        return cls(days, start, end)


def parse_windows(raw: list[dict]) -> list[Window]:
    return [Window.parse(w) for w in raw]


def _in_window(local: datetime, windows: list[Window]) -> bool:
    t = local.time()
    return any(local.weekday() in w.days and w.start <= t < w.end for w in windows)


def next_window_start(now: datetime, windows: list[Window], tz: str) -> datetime | None:
    """Next start of an analysis window strictly after `now` (searches 8 days ahead)."""
    zone = ZoneInfo(tz)
    local = now.astimezone(zone)
    best: datetime | None = None
    for offset in range(0, 8):
        day = (local + timedelta(days=offset)).date()
        for w in windows:
            if day.weekday() not in w.days:
                continue
            start = datetime.combine(day, w.start, tzinfo=zone)
            if start > local and (best is None or start < best):
                best = start
        if best is not None:
            break
    return best


def compute_state(
    now: datetime,
    windows: list[Window],
    tz: str,
    paused: bool,
    health: ProviderHealth,
) -> KitsuneState:
    # Order matters: an operator pause or a broken provider overrides the schedule.
    if paused:
        return KitsuneState.PAUSED
    if health is ProviderHealth.DOWN:
        return KitsuneState.UNAVAILABLE
    if not _in_window(now.astimezone(ZoneInfo(tz)), windows):
        return KitsuneState.BREAK
    if health is ProviderHealth.DEGRADED:
        return KitsuneState.DEGRADED
    return KitsuneState.ACTIVE
