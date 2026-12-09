import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.conftest import auth


@pytest.mark.parametrize("stmt", ["UPDATE audit_records SET action = 'x'", "DELETE FROM audit_records"])
def test_audit_is_append_only_for_app(app_engine, world, stmt):
    with pytest.raises(DBAPIError):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": world.tenant_a})
            c.execute(text(stmt))


def test_audit_is_append_only_even_for_owner(owner_engine, client, world):
    client.post("/api/v1/sites", headers=auth("alice-admin-a"), json={"name": "Audit Probe"})
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as c:
            c.execute(text("DELETE FROM audit_records"))


def test_tenant_cannot_read_other_tenants_audit(client, world):
    client.post("/api/v1/sites", headers=auth("bob-admin-b"), json={"name": "Beta Branch"})
    a_targets = {a["target_id"] for a in client.get("/api/v1/audit", headers=auth("alice-admin-a")).json()}
    b_sites = {s["id"] for s in client.get("/api/v1/sites", headers=auth("bob-admin-b")).json()}
    assert not (a_targets & b_sites)


def test_platform_admin_creates_tenant_with_admin(client, world):
    r = client.post("/api/v1/platform/tenants", headers=auth("pat-platform"), json={
        "name": "Gamma Health", "hosting_mode": "ehs_hosted", "service_mode": "hybrid",
        "first_admin_user_id": "01JUSERGINAGGGGGGGGGGGGGGG"})
    assert r.status_code == 201, r.text
    tid = r.json()["id"]
    me = client.get("/api/v1/me", headers=auth("gina-new")).json()
    assert [m["tenant_id"] for m in me["memberships"]] == [tid]
    # new tenant is empty and isolated
    assert client.get("/api/v1/events", headers=auth("gina-new")).json() == []
    st = client.get("/api/v1/kitsune/status", headers=auth("gina-new")).json()
    assert st["timezone"] == "Europe/Sarajevo"


def test_non_platform_user_cannot_create_tenant(client):
    r = client.post("/api/v1/platform/tenants", headers=auth("alice-admin-a"),
                    json={"name": "Rogue", "hosting_mode": "ehs_hosted", "service_mode": "hybrid"})
    assert r.status_code == 403


def test_tenant_list_requires_platform(client):
    assert client.get("/api/v1/platform/tenants", headers=auth("max-manager-ab")).status_code == 403
    names = {t["name"] for t in client.get("/api/v1/platform/tenants", headers=auth("pat-platform")).json()}
    assert {"Hospital Alpha", "Clinic Beta"} <= names


def test_me_lists_only_own_memberships(client, world):
    me = client.get("/api/v1/me", headers=auth("max-manager-ab")).json()
    assert {m["tenant_id"] for m in me["memberships"]} == {world.tenant_a, world.tenant_b}
    me = client.get("/api/v1/me", headers=auth("alice-admin-a")).json()
    assert {m["tenant_id"] for m in me["memberships"]} == {world.tenant_a}


def test_me_reports_roles_and_permissions_per_tenant(client, world):
    admin = client.get("/api/v1/me", headers=auth("alice-admin-a")).json()["memberships"][0]
    assert admin["roles"] == ["tenant_admin"]
    assert {"kitsune:control", "audit:read", "events:read"} <= set(admin["permissions"])

    viewer = client.get("/api/v1/me", headers=auth("vera-viewer-a")).json()["memberships"][0]
    assert viewer["roles"] == ["tenant_viewer"]
    assert "kitsune:control" not in viewer["permissions"]
    assert "sites:write" not in viewer["permissions"]


def test_me_omits_expired_memberships(client, world, owner_engine):
    mid = "01JUSERNINANNNNNNNNNNNNNEX"
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO memberships (id, user_id, tenant_id, role, expires_at) "
                       "VALUES (:id, '01JUSERNINANNNNNNNNNNNNNNN', :t, 'tenant_viewer', now() - interval '1 hour')"),
                  {"id": mid, "t": world.tenant_a})
    try:
        assert client.get("/api/v1/me", headers=auth("nina-nobody")).json()["memberships"] == []
        assert client.get("/api/v1/events", headers=auth("nina-nobody", world.tenant_a)).status_code == 403
    finally:
        with owner_engine.begin() as c:
            c.execute(text("DELETE FROM memberships WHERE id = :id"), {"id": mid})
