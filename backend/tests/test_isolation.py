"""Acceptance criteria 1, 2 and 15 (tenant isolation) at API and database level."""
import pytest
from sqlalchemy import text

from tests.conftest import IDS, auth


# ---------------------------------------------------------------- API level
def test_tenant_sees_only_own_assets_and_events(client, world):
    r = client.get("/api/v1/assets", headers=auth("alice-admin-a"))
    assert r.status_code == 200
    ids = {a["id"] for a in r.json()}
    assert world.asset_a in ids and world.asset_b not in ids

    r = client.get("/api/v1/events", headers=auth("alice-admin-a"))
    ids = {e["event_id"] for e in r.json()}
    assert world.event_a in ids and world.event_b not in ids


@pytest.mark.parametrize("path", ["/api/v1/assets/{asset_b}", "/api/v1/events/{event_b}"])
def test_id_substitution_returns_404(client, world, path):
    r = client.get(path.format(asset_b=world.asset_b, event_b=world.event_b), headers=auth("alice-admin-a"))
    assert r.status_code == 404


def test_tenant_header_spoofing_is_refused(client, world):
    r = client.get("/api/v1/events", headers=auth("alice-admin-a", tenant=world.tenant_b))
    assert r.status_code == 403
    # A non-existent tenant gets the same answer: no enumeration.
    r2 = client.get("/api/v1/events", headers=auth("alice-admin-a", tenant="01JNOPENOPENOPENOPENOPENOP"))
    assert r2.status_code == 403 and r2.json() == r.json()


def test_tenant_id_in_body_is_rejected(client, world):
    r = client.post("/api/v1/sites", headers=auth("alice-admin-a"),
                    json={"name": "Injected", "tenant_id": world.tenant_b})
    assert r.status_code == 422


def test_created_site_belongs_to_context_tenant(client, world, owner_engine):
    r = client.post("/api/v1/sites", headers=auth("alice-admin-a"),
                    json={"name": "Branch North", "timezone": "Europe/Sarajevo"})
    assert r.status_code == 201
    with owner_engine.connect() as c:
        t = c.execute(text("SELECT tenant_id FROM sites WHERE id = :i"), {"i": r.json()["id"]}).scalar()
    assert t == world.tenant_a
    # and tenant B cannot see it
    names = [s["name"] for s in client.get("/api/v1/sites", headers=auth("bob-admin-b")).json()]
    assert "Branch North" not in names


def test_analyst_limited_to_assigned_tenant(client, world):
    assert client.get("/api/v1/events", headers=auth("sam-analyst-a", tenant=world.tenant_b)).status_code == 403
    ids = {e["event_id"] for e in client.get("/api/v1/events", headers=auth("sam-analyst-a")).json()}
    assert world.event_a in ids and world.event_b not in ids


def test_multi_tenant_manager_must_choose_and_sees_one_tenant_at_a_time(client, world):
    assert client.get("/api/v1/events", headers=auth("max-manager-ab")).status_code == 400
    a = {e["event_id"] for e in client.get("/api/v1/events", headers=auth("max-manager-ab", world.tenant_a)).json()}
    b = {e["event_id"] for e in client.get("/api/v1/events", headers=auth("max-manager-ab", world.tenant_b)).json()}
    assert world.event_a in a and world.event_b not in a
    assert world.event_b in b and world.event_a not in b


def test_user_without_membership_gets_nothing(client):
    assert client.get("/api/v1/events", headers=auth("nina-nobody")).status_code == 403


def test_platform_admin_has_no_routine_event_access(client, world):
    assert client.get("/api/v1/events", headers=auth("pat-platform")).status_code == 403
    assert client.get("/api/v1/events", headers=auth("pat-platform", world.tenant_a)).status_code == 403


def test_viewer_cannot_write(client):
    r = client.post("/api/v1/sites", headers=auth("vera-viewer-a"), json={"name": "Nope"})
    assert r.status_code == 403


def test_privileged_role_requires_mfa(client):
    assert client.get("/api/v1/events", headers=auth("alice-admin-a", mfa=False)).status_code == 403


@pytest.mark.parametrize("kw", [{"expires_in": -120}, {"issuer": "https://evil/realms/ehs"},
                                {"audience": "other-api"}])
def test_bad_tokens_rejected(client, kw):
    assert client.get("/api/v1/events", headers=auth("alice-admin-a", **kw)).status_code == 401


def test_token_signed_with_other_key_rejected(client):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    assert client.get("/api/v1/events", headers=auth("alice-admin-a", key=other)).status_code == 401


def test_missing_token(client):
    assert client.get("/api/v1/events").status_code == 401


# ---------------------------------------------------------------- database level (RLS)
def _ctx(conn, tenant=""):
    conn.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tenant})


def test_app_role_does_not_own_tables(app_engine):
    with app_engine.connect() as c:
        owner = c.execute(text("SELECT tableowner FROM pg_tables WHERE tablename = 'security_events'")).scalar()
        me = c.execute(text("SELECT current_user")).scalar()
        bypass = c.execute(text("SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = current_user")).scalar()
    assert owner != me and bypass is False


def test_rls_filters_even_without_where_clause(app_engine, world):
    with app_engine.begin() as c:
        _ctx(c, world.tenant_a)
        rows = c.execute(text("SELECT tenant_id FROM security_events")).scalars().all()
    assert rows and set(rows) == {world.tenant_a}


@pytest.mark.parametrize("table", ["sites", "assets", "agents", "security_events", "enrollment_tokens"])
def test_rls_no_context_returns_nothing(app_engine, world, table):
    with app_engine.begin() as c:
        _ctx(c, "")
        assert c.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0


def test_rls_blocks_cross_tenant_insert(app_engine, world):
    from sqlalchemy.exc import DBAPIError
    with pytest.raises(DBAPIError):
        with app_engine.begin() as c:
            _ctx(c, world.tenant_a)
            c.execute(text("INSERT INTO sites (id, tenant_id, name) VALUES ('01JXXXXXXXXXXXXXXXXXXXXXXX', :t, 'x')"),
                      {"t": world.tenant_b})


def test_rls_blocks_cross_tenant_update(app_engine, world):
    with app_engine.begin() as c:
        _ctx(c, world.tenant_a)
        n = c.execute(text("UPDATE assets SET hostname = 'pwned' WHERE id = :i"), {"i": world.asset_b}).rowcount
    assert n == 0


def test_composite_fk_blocks_cross_tenant_reference(owner_engine, world):
    """Even the owner (no RLS) cannot attach tenant A's asset to tenant B's site."""
    from sqlalchemy.exc import IntegrityError
    with pytest.raises(IntegrityError):
        with owner_engine.begin() as c:
            c.execute(text("INSERT INTO assets (id, tenant_id, site_id, asset_type, hostname) "
                           "VALUES ('01JYYYYYYYYYYYYYYYYYYYYYYY', :t, :s, 'server', 'x')"),
                      {"t": world.tenant_a, "s": world.site_b})


def test_context_does_not_leak_between_transactions(app_engine, world):
    with app_engine.connect() as c:
        with c.begin():
            _ctx(c, world.tenant_a)
        with c.begin():
            assert c.execute(text("SELECT count(*) FROM security_events")).scalar() == 0


def test_resolve_agent_function_returns_only_requested_agent(app_engine, world):
    with app_engine.begin() as c:
        rows = c.execute(text("SELECT * FROM ehs_resolve_agent('ehs-soc-01', '001')")).all()
        none = c.execute(text("SELECT * FROM ehs_resolve_agent('ehs-soc-01', '999')")).all()
    assert len(rows) == 1 and rows[0].tenant_id == world.tenant_a and none == []


def test_syslog_sources_are_tenant_isolated(app_engine, owner_engine, world):
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO syslog_sources (id, tenant_id, site_id, asset_id, engine_instance, source_ip)"
                       " VALUES ('01JSYSLOGSRCISO00000000000', :t, :s, :a, 'iso-inst', '198.51.100.1')"),
                  {"t": world.tenant_b, "s": world.site_b, "a": world.asset_b})
    with app_engine.begin() as c:
        _ctx(c, world.tenant_a)
        assert c.execute(text("SELECT count(*) FROM syslog_sources WHERE engine_instance = 'iso-inst'")).scalar() == 0
    with app_engine.begin() as c:
        rows = c.execute(text("SELECT * FROM ehs_resolve_syslog_source('iso-inst', '198.51.100.1')")).all()
        none = c.execute(text("SELECT * FROM ehs_resolve_syslog_source('iso-inst', '198.51.100.2')")).all()
    assert len(rows) == 1 and rows[0].tenant_id == world.tenant_b and none == []
