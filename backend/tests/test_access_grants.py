"""Acceptance criterion 10: remote EHS access is approved, time-limited and revocable."""
import itertools

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.ids import new_id
from tests.conftest import ISSUER, auth

_n = itertools.count(1)


@pytest.fixture
def engineer(owner_engine, world):
    """A fresh EHS support engineer with memberships in tenants A and B."""
    sub = f"eng-{next(_n)}"
    uid = new_id()
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO users (id, issuer, subject, display_name) VALUES (:id, :iss, :sub, :n)"),
                  {"id": uid, "iss": ISSUER, "sub": sub, "n": f"Engineer {sub}"})
        for t in (world.tenant_a, world.tenant_b):
            c.execute(text("INSERT INTO memberships (id, user_id, tenant_id, role) "
                           "VALUES (:id, :u, :t, 'ehs_support_engineer')"), {"id": new_id(), "u": uid, "t": t})
    return {"sub": sub, "id": uid}


def eng(e, tenant):
    return auth(e["sub"], tenant)


REQUEST = {"scope": "view", "reason": "Agent on alpha-dc01 stopped reporting, ticket SUP-42", "ticket_ref": "SUP-42",
           "duration_minutes": 60}


def request_access(client, e, world, body=REQUEST):
    r = client.post("/api/v1/access-grants", json=body, headers=eng(e, world.tenant_a))
    assert r.status_code == 201, r.text
    return r.json()


def approve(client, grant_id, world):
    r = client.post(f"/api/v1/access-grants/{grant_id}/approve", json={"note": "OK for today"},
                    headers=auth("alice-admin-a"))
    assert r.status_code == 200, r.text
    return r.json()


def audit_actions(owner_engine, grant_id):
    with owner_engine.connect() as c:
        return c.execute(text("SELECT action, details FROM audit_records WHERE target_id = :g ORDER BY occurred_at, id"),
                         {"g": grant_id}).all()


def test_without_a_grant_an_engineer_sees_assets_but_not_events(client, world, engineer):
    assert client.get("/api/v1/assets", headers=eng(engineer, world.tenant_a)).status_code == 200
    assert client.get("/api/v1/events", headers=eng(engineer, world.tenant_a)).status_code == 403


def test_request_approve_use_and_audit(client, world, engineer, owner_engine):
    g = request_access(client, engineer, world)
    assert g["state"] == "requested" and g["grantee_name"] == f"Engineer {engineer['sub']}"
    assert client.post("/api/v1/access-grants", json=REQUEST, headers=eng(engineer, world.tenant_a)).status_code == 409

    # Requesting doesn't grant anything yet.
    assert client.get("/api/v1/events", headers=eng(engineer, world.tenant_a)).status_code == 403

    g = approve(client, g["id"], world)
    assert g["state"] == "active" and g["decided_by"] == "01JUSERALICEAAAAAAAAAAAAAA"

    r = client.get("/api/v1/events", headers=eng(engineer, world.tenant_a))
    assert r.status_code == 200
    me = client.get("/api/v1/me", headers=auth(engineer["sub"])).json()
    a = next(m for m in me["memberships"] if m["tenant_id"] == world.tenant_a)
    b = next(m for m in me["memberships"] if m["tenant_id"] == world.tenant_b)
    assert a["access_grant"]["id"] == g["id"] and "events:read" in a["permissions"]
    assert b["access_grant"] is None and "events:read" not in b["permissions"]

    actions = audit_actions(owner_engine, g["id"])
    assert [x.action for x in actions][:2] == ["access_grant.request", "access_grant.approve"]
    used = [x for x in actions if x.action == "access_grant.used"]
    assert any(u.details["path"] == "/api/v1/events" and u.details["method"] == "GET" for u in used)


def test_view_scope_does_not_allow_enrollment(client, world, engineer):
    approve(client, request_access(client, engineer, world)["id"], world)
    r = client.post("/api/v1/enrollment-tokens", json={"site_id": world.site_a}, headers=eng(engineer, world.tenant_a))
    assert r.status_code == 403


def test_grant_ends_on_its_own(client, world, engineer, owner_engine):
    g = approve(client, request_access(client, engineer, world)["id"], world)
    with owner_engine.begin() as c:
        c.execute(text("UPDATE access_grants SET starts_at = now() - interval '2 hours', "
                       "expires_at = now() - interval '1 hour' WHERE id = :g"), {"g": g["id"]})
    assert client.get("/api/v1/events", headers=eng(engineer, world.tenant_a)).status_code == 403
    listed = client.get("/api/v1/access-grants", headers=auth("alice-admin-a")).json()
    assert next(x for x in listed if x["id"] == g["id"])["state"] == "expired"
    me = client.get("/api/v1/me", headers=auth(engineer["sub"])).json()
    assert all(m["access_grant"] is None for m in me["memberships"])
    # Expired means a new request is allowed.
    request_access(client, engineer, world)


def test_tenant_admin_can_revoke_at_any_time(client, world, engineer, owner_engine):
    g = approve(client, request_access(client, engineer, world)["id"], world)
    r = client.post(f"/api/v1/access-grants/{g['id']}/revoke", json={"note": "Work finished"},
                    headers=auth("alice-admin-a"))
    assert r.status_code == 200 and r.json()["state"] == "revoked"
    assert client.get("/api/v1/events", headers=eng(engineer, world.tenant_a)).status_code == 403
    assert client.post(f"/api/v1/access-grants/{g['id']}/revoke", json={},
                       headers=auth("alice-admin-a")).status_code == 409
    assert audit_actions(owner_engine, g["id"])[-1].action == "access_grant.revoke"


def test_engineer_can_give_up_access_or_withdraw_a_request(client, world, engineer):
    g = request_access(client, engineer, world)
    r = client.post(f"/api/v1/access-grants/{g['id']}/revoke", json={}, headers=eng(engineer, world.tenant_a))
    assert r.json()["state"] == "cancelled"
    g = approve(client, request_access(client, engineer, world)["id"], world)
    r = client.post(f"/api/v1/access-grants/{g['id']}/revoke", json={}, headers=eng(engineer, world.tenant_a))
    assert r.json()["state"] == "revoked"


def test_rejected_request_grants_nothing(client, world, engineer):
    g = request_access(client, engineer, world)
    r = client.post(f"/api/v1/access-grants/{g['id']}/reject", json={"note": "Not needed"},
                    headers=auth("alice-admin-a"))
    assert r.json()["state"] == "rejected"
    assert client.post(f"/api/v1/access-grants/{g['id']}/approve", json={},
                       headers=auth("alice-admin-a")).status_code == 409
    assert client.get("/api/v1/events", headers=eng(engineer, world.tenant_a)).status_code == 403


def test_only_the_tenants_admin_can_decide(client, world, engineer):
    g = request_access(client, engineer, world)
    # Viewer, the engineer, and the other tenant's admin can't approve.
    assert client.post(f"/api/v1/access-grants/{g['id']}/approve", json={},
                       headers=auth("vera-viewer-a")).status_code == 403
    assert client.post(f"/api/v1/access-grants/{g['id']}/approve", json={},
                       headers=eng(engineer, world.tenant_a)).status_code == 403
    assert client.post(f"/api/v1/access-grants/{g['id']}/approve", json={},
                       headers=auth("bob-admin-b")).status_code == 404
    assert all(x["id"] != g["id"] for x in client.get("/api/v1/access-grants", headers=auth("bob-admin-b")).json())


def test_self_approval_is_impossible_even_in_the_database(world, engineer, owner_engine):
    gid = new_id()
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO access_grants (id, tenant_id, grantee_user_id, scope, reason, duration_minutes) "
                       "VALUES (:id, :t, :u, 'view', 'self approval test', 60)"),
                  {"id": gid, "t": world.tenant_a, "u": engineer["id"]})
    with pytest.raises(IntegrityError), owner_engine.begin() as c:
        c.execute(text("UPDATE access_grants SET status = 'approved', decided_by = grantee_user_id, "
                       "starts_at = now(), expires_at = now() + interval '1 hour' WHERE id = :id"), {"id": gid})


def test_approved_window_cannot_exceed_the_request(world, engineer, owner_engine):
    with pytest.raises(IntegrityError), owner_engine.begin() as c:
        c.execute(text("INSERT INTO access_grants (id, tenant_id, grantee_user_id, scope, reason, duration_minutes, "
                       "status, decided_by, starts_at, expires_at) VALUES (:id, :t, :u, 'view', 'window too long', 60, "
                       "'approved', '01JUSERALICEAAAAAAAAAAAAAA', now(), now() + interval '2 hours')"),
                  {"id": new_id(), "t": world.tenant_a, "u": engineer["id"]})


def test_a_grant_in_one_tenant_gives_nothing_in_another(client, world, engineer):
    approve(client, request_access(client, engineer, world)["id"], world)
    assert client.get("/api/v1/events", headers=eng(engineer, world.tenant_a)).status_code == 200
    assert client.get("/api/v1/events", headers=eng(engineer, world.tenant_b)).status_code == 403


def test_stale_requests_cannot_be_approved(client, world, engineer, owner_engine):
    g = request_access(client, engineer, world)
    with owner_engine.begin() as c:
        c.execute(text("UPDATE access_grants SET requested_at = now() - interval '25 hours' WHERE id = :g"),
                  {"g": g["id"]})
    r = client.post(f"/api/v1/access-grants/{g['id']}/approve", json={}, headers=auth("alice-admin-a"))
    assert r.status_code == 409 and "expired" in r.json()["detail"]


@pytest.mark.parametrize("patch", [{"reason": "short"}, {"duration_minutes": 1441}, {"duration_minutes": 5},
                                   {"scope": "admin"}, {"tenant_id": "01JTENANTBBBBBBBBBBBBBBBBB"}])
def test_invalid_requests_are_refused(client, world, engineer, patch):
    r = client.post("/api/v1/access-grants", json={**REQUEST, **patch}, headers=eng(engineer, world.tenant_a))
    assert r.status_code == 422


def test_listing_engineers_see_their_own_auditors_see_all(client, world, engineer, owner_engine):
    mine = request_access(client, engineer, world)
    other = new_id()
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO access_grants (id, tenant_id, grantee_user_id, scope, reason, duration_minutes) "
                       "VALUES (:id, :t, '01JUSERSAMAAAAAAAAAAAAAAAA', 'view', 'someone else asking', 60)"),
                  {"id": other, "t": world.tenant_a})
    seen = {x["id"] for x in client.get("/api/v1/access-grants", headers=eng(engineer, world.tenant_a)).json()}
    assert mine["id"] in seen and other not in seen
    seen = {x["id"] for x in client.get("/api/v1/access-grants", headers=auth("vera-viewer-a")).json()}
    assert {mine["id"], other} <= seen
    assert client.get("/api/v1/access-grants", headers=auth("sam-analyst-a")).status_code == 403


def test_grant_needs_mfa_like_any_privileged_access(client, world, engineer):
    approve(client, request_access(client, engineer, world)["id"], world)
    r = client.get("/api/v1/events", headers=auth(engineer["sub"], world.tenant_a, mfa=False))
    assert r.status_code == 403 and "MFA" in r.json()["detail"]
