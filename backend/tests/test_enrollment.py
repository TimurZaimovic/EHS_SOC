"""Acceptance criterion 5: enrollment is tenant/site-bound, short-lived, single-use and revocable."""
from datetime import timedelta

from sqlalchemy import text

from tests.conftest import auth


def _new_token(client, world, **body):
    r = client.post("/api/v1/enrollment-tokens", headers=auth("alice-admin-a"),
                    json={"site_id": world.site_a, **body})
    assert r.status_code == 201, r.text
    return r.json()


def _exchange(client, token, hostname="ws-001"):
    return client.post("/api/v1/agent-enrollment/exchange",
                       json={"token": token, "hostname": hostname, "os_name": "Windows 11"})


def test_token_shown_once_and_stored_hashed(client, world, owner_engine):
    tok = _new_token(client, world)
    assert tok["token"].startswith("ehs_enr_")
    listed = client.get("/api/v1/enrollment-tokens", headers=auth("alice-admin-a")).json()
    assert all("token" not in t for t in listed)
    with owner_engine.connect() as c:
        stored = c.execute(text("SELECT token_hash FROM enrollment_tokens WHERE id = :i"), {"i": tok["id"]}).scalar()
    assert tok["token"] not in stored and len(stored) == 64


def test_exchange_creates_agent_in_token_tenant_and_site(client, world, registry, owner_engine):
    tok = _new_token(client, world)
    r = _exchange(client, tok["token"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["client_key"].startswith("KEY-") and body["manager_address"] == "ehs-soc-01.test"
    with owner_engine.connect() as c:
        row = c.execute(text("SELECT tenant_id, site_id FROM agents WHERE id = :i"), {"i": body["agent_id"]}).first()
    assert (row.tenant_id, row.site_id) == (world.tenant_a, world.site_a)
    assert registry.calls[-1][1] == f"t-{world.tenant_a.lower()}-s-{world.site_a.lower()}"
    # visible to tenant A, not to tenant B
    assert any(a["hostname"] == "ws-001" for a in client.get("/api/v1/assets", headers=auth("alice-admin-a")).json())
    assert not any(a["hostname"] == "ws-001" for a in client.get("/api/v1/assets", headers=auth("bob-admin-b")).json())


def test_token_is_single_use(client, world):
    tok = _new_token(client, world)
    assert _exchange(client, tok["token"], "ws-a").status_code == 200
    assert _exchange(client, tok["token"], "ws-b").status_code == 401


def test_revoked_token_rejected(client, world):
    tok = _new_token(client, world)
    assert client.delete(f"/api/v1/enrollment-tokens/{tok['id']}", headers=auth("alice-admin-a")).status_code == 204
    assert _exchange(client, tok["token"]).status_code == 401


def test_expired_token_rejected(client, world, owner_engine):
    tok = _new_token(client, world)
    with owner_engine.begin() as c:
        c.execute(text("UPDATE enrollment_tokens SET expires_at = now() - interval '1 minute' WHERE id = :i"),
                  {"i": tok["id"]})
    assert _exchange(client, tok["token"]).status_code == 401


def test_unknown_token_rejected(client):
    assert _exchange(client, "ehs_enr_" + "x" * 40).status_code == 401


def test_backend_failure_does_not_consume_token(client, world, registry):
    tok = _new_token(client, world)
    registry.fail = True
    assert _exchange(client, tok["token"]).status_code == 503
    registry.fail = False
    assert _exchange(client, tok["token"]).status_code == 200


def test_ttl_is_capped(client, world):
    from datetime import datetime
    tok = _new_token(client, world, ttl_minutes=100000)
    created = datetime.fromisoformat(tok["created_at"])
    expires = datetime.fromisoformat(tok["expires_at"])
    assert expires - created <= timedelta(minutes=1441)


def test_cannot_create_token_for_other_tenants_site(client, world):
    r = client.post("/api/v1/enrollment-tokens", headers=auth("alice-admin-a"), json={"site_id": world.site_b})
    assert r.status_code == 404


def test_cannot_revoke_other_tenants_token(client, world):
    r = client.post("/api/v1/enrollment-tokens", headers=auth("bob-admin-b"), json={"site_id": world.site_b})
    assert client.delete(f"/api/v1/enrollment-tokens/{r.json()['id']}", headers=auth("alice-admin-a")).status_code == 404


def test_enrollment_is_audited(client, world):
    tok = _new_token(client, world)
    agent_id = _exchange(client, tok["token"], "ws-audit").json()["agent_id"]
    actions = {(a["action"], a["target_id"]) for a in client.get("/api/v1/audit", headers=auth("alice-admin-a")).json()}
    assert ("enrollment_token.create", tok["id"]) in actions
    assert ("agent.enroll", agent_id) in actions
