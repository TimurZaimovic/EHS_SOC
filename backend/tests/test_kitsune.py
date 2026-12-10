"""Acceptance criterion 16 and KITSUNE status presentation."""
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from app.kitsune.schedule import KitsuneState, ProviderHealth, compute_state, next_window_start, parse_windows
from tests.conftest import auth

TZ = "Europe/Sarajevo"
W = parse_windows([{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "12:00"},
                   {"days": [0, 1, 2, 3, 4], "start": "13:00", "end": "17:00"}])


def at(y, m, d, hh, mm=0):
    return datetime(y, m, d, hh, mm, tzinfo=ZoneInfo(TZ))


@pytest.mark.parametrize("when,paused,health,expected", [
    (at(2026, 12, 9, 9), False, ProviderHealth.OK, KitsuneState.ACTIVE),          # Wed 09:00
    (at(2026, 12, 9, 12, 30), False, ProviderHealth.OK, KitsuneState.BREAK),      # lunch break
    (at(2026, 12, 12, 10), False, ProviderHealth.OK, KitsuneState.BREAK),         # Saturday
    (at(2026, 12, 9, 9), True, ProviderHealth.OK, KitsuneState.PAUSED),
    (at(2026, 12, 9, 9), False, ProviderHealth.DOWN, KitsuneState.UNAVAILABLE),
    (at(2026, 12, 9, 9), False, ProviderHealth.DEGRADED, KitsuneState.DEGRADED),
    (at(2026, 12, 9, 20), True, ProviderHealth.OK, KitsuneState.PAUSED),          # pause wins over break
])
def test_state(when, paused, health, expected):
    assert compute_state(when, W, TZ, paused, health) is expected


def test_never_active_outside_window_even_if_healthy():
    for hour in (0, 7, 12, 17, 23):
        assert compute_state(at(2026, 12, 9, hour), W, TZ, False, ProviderHealth.OK) is not KitsuneState.ACTIVE


def test_next_window():
    assert next_window_start(at(2026, 12, 9, 12, 30), W, TZ) == at(2026, 12, 9, 13)
    assert next_window_start(at(2026, 12, 11, 18), W, TZ) == at(2026, 12, 14, 8)   # Fri evening -> Mon


@pytest.mark.parametrize("bad", [[{"days": [], "start": "08:00", "end": "09:00"}],
                                 [{"days": [7], "start": "08:00", "end": "09:00"}],
                                 [{"days": [1], "start": "10:00", "end": "09:00"}]])
def test_invalid_windows(bad):
    with pytest.raises(ValueError):
        parse_windows(bad)


def test_status_endpoint_and_pause_is_audited(client, world):
    st = client.get("/api/v1/kitsune/status", headers=auth("alice-admin-a")).json()
    assert st["state"] in {s.value for s in KitsuneState}
    assert "do not depend on KITSUNE" in st["note"]

    assert client.put("/api/v1/kitsune/pause", headers=auth("alice-admin-a"),
                      json={"paused": True, "reason": "maintenance"}).status_code == 204
    st = client.get("/api/v1/kitsune/status", headers=auth("alice-admin-a")).json()
    assert st["state"] == "paused" and st["next_scheduled_analysis"] is None
    assert st["paused"] is True and st["paused_reason"] == "maintenance"
    assert isinstance(st["windows"], list)
    actions = [a["action"] for a in client.get("/api/v1/audit", headers=auth("alice-admin-a")).json()]
    assert "kitsune.pause" in actions
    client.put("/api/v1/kitsune/pause", headers=auth("alice-admin-a"), json={"paused": False})


def test_viewer_cannot_pause(client):
    assert client.put("/api/v1/kitsune/pause", headers=auth("vera-viewer-a"),
                      json={"paused": True}).status_code == 403


def test_pause_in_one_tenant_does_not_affect_other(client, world):
    client.put("/api/v1/kitsune/pause", headers=auth("alice-admin-a"), json={"paused": True})
    b = client.get("/api/v1/kitsune/status", headers=auth("bob-admin-b")).json()
    assert b["state"] != "paused"
    client.put("/api/v1/kitsune/pause", headers=auth("alice-admin-a"), json={"paused": False})
