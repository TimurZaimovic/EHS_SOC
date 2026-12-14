"""Operator commands (app.admin): tenant/site setup, roles, and importing agents that were
registered on the Wazuh manager outside the platform."""
import pytest
from sqlalchemy import text

from app.admin import (AdminError, add_syslog_source, create_site, create_tenant, grant_role,
                       import_wazuh_agents, make_platform_admin)
from app.db import make_session
from app.integrations.wazuh.client import WazuhAgentInfo
from tests.conftest import ISSUER, auth


def _agent(i, name, groups, os_name="Microsoft Windows Server 2022"):
    return WazuhAgentInfo(i, name, groups, os_name, "10.0", "Wazuh v4.14.11")


@pytest.fixture
def session(world):
    s = make_session()
    yield s
    s.close()


def test_tenant_site_and_import(session, owner_engine):
    t = create_tenant(session, "Admin CLI Tenant", "ehs_hosted", "managed_soc")
    create_site(session, "Admin CLI Tenant", "pilot", "Europe/Sarajevo")
    create_site(session, "Admin CLI Tenant", "cloud-production", "Europe/Sarajevo")
    agents = [
        _agent("000", "ehs-soc-01", [], "Ubuntu"),
        _agent("001", "ehs-soc-02", ["default", "ehs-internal-pilot"], "Ubuntu"),
        _agent("004", "SectraSBKMON", ["cloud-production"]),
        _agent("009", "stray", ["default"]),
    ]
    r = import_wazuh_agents(session, agents, "adm-1", "Admin CLI Tenant",
                            {"ehs-internal-pilot": "pilot", "cloud-production": "cloud-production"},
                            manager_site="pilot")
    session.commit()
    assert sorted(x.split()[0] for x in r.imported) == ["000", "001", "004"]
    assert r.skipped_unmapped == ["009 stray"]

    with owner_engine.connect() as c:
        rows = c.execute(text(
            "SELECT a.engine_agent_id, s.name, x.hostname, x.os_name FROM agents a "
            "JOIN sites s ON s.id = a.site_id JOIN assets x ON x.id = a.asset_id "
            "WHERE a.engine_instance = 'adm-1' ORDER BY 1")).all()
        assert [(r[0], r[1], r[2]) for r in rows] == [
            ("000", "pilot", "ehs-soc-01"), ("001", "pilot", "ehs-soc-02"),
            ("004", "cloud-production", "SectraSBKMON")]
        n_audit = c.execute(text("SELECT count(*) FROM audit_records WHERE tenant_id = :t "
                                 "AND action = 'agent.import'"), {"t": t.id}).scalar()
        assert n_audit == 3
        assert c.execute(text("SELECT count(*) FROM kitsune_schedules WHERE tenant_id = :t"),
                         {"t": t.id}).scalar() == 1

    # A second run imports nothing twice.
    r2 = import_wazuh_agents(session, agents, "adm-1", "Admin CLI Tenant",
                             {"ehs-internal-pilot": "pilot", "cloud-production": "cloud-production"},
                             manager_site="pilot")
    session.commit()
    assert r2.imported == [] and len(r2.skipped_existing) == 3


def test_import_dry_run_writes_nothing(session, owner_engine):
    create_tenant(session, "Dry Run Tenant", "ehs_hosted", "managed_soc")
    create_site(session, "Dry Run Tenant", "pilot", "UTC")
    session.commit()
    r = import_wazuh_agents(session, [_agent("002", "CLAUDE", ["ehs-internal-pilot"])], "adm-2",
                            "Dry Run Tenant", {"ehs-internal-pilot": "pilot"}, None, dry_run=True)
    session.rollback()
    assert r.imported == ["002 CLAUDE -> pilot"]
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM agents WHERE engine_instance = 'adm-2'")).scalar() == 0


def test_import_does_not_take_over_another_tenants_agent(session, world):
    # Agent 001 on instance ehs-soc-01 belongs to tenant A (conftest world).
    create_tenant(session, "Takeover Tenant", "ehs_hosted", "managed_soc")
    create_site(session, "Takeover Tenant", "pilot", "UTC")
    r = import_wazuh_agents(session, [_agent("001", "alpha-dc01", ["g"])], "ehs-soc-01",
                            "Takeover Tenant", {"g": "pilot"}, None)
    session.commit()
    assert r.imported == [] and r.skipped_existing == ["001 alpha-dc01"]


def test_import_refuses_unknown_site_and_tenant(session):
    create_tenant(session, "Site Check Tenant", "ehs_hosted", "managed_soc")
    session.commit()
    with pytest.raises(AdminError):
        import_wazuh_agents(session, [], "adm-3", "Site Check Tenant", {"g": "nope"}, None)
    session.rollback()
    with pytest.raises(AdminError):
        import_wazuh_agents(session, [], "adm-3", "No Such Tenant", {}, None)
    session.rollback()


def test_roles_need_a_signed_in_user(session, owner_engine, client):
    create_tenant(session, "Roles Tenant", "ehs_hosted", "managed_soc")
    session.commit()
    with pytest.raises(AdminError):
        grant_role(session, "nobody@example.org", "Roles Tenant", "tenant_admin")
    session.rollback()

    # First sign-in records the identity (with its e-mail); then roles can be granted.
    client.get("/api/v1/me", headers=auth("olga-operator"))
    grant_role(session, "olga-operator@test", "Roles Tenant", "tenant_admin")
    make_platform_admin(session, "olga-operator@test")
    session.commit()
    me = client.get("/api/v1/me", headers=auth("olga-operator")).json()
    assert len(me["memberships"]) == 1
    assert client.get("/api/v1/platform/tenants", headers=auth("olga-operator")).status_code == 200
    with owner_engine.connect() as c:
        actions = {r[0] for r in c.execute(text(
            "SELECT action FROM audit_records WHERE actor_id = 'admin-cli' AND target_id = "
            "(SELECT id FROM users WHERE issuer = :i AND subject = 'olga-operator')"), {"i": ISSUER})}
    assert actions == {"membership.grant", "user.platform_role_granted"}

    with pytest.raises(AdminError):
        grant_role(session, "olga-operator@test", "Roles Tenant", "tenant_admin")  # twice
    session.rollback()


def test_add_syslog_source(session, owner_engine):
    create_tenant(session, "Syslog Tenant", "ehs_hosted", "managed_soc")
    create_site(session, "Syslog Tenant", "cloud-production", "Europe/Sarajevo")
    src = add_syslog_source(session, "Syslog Tenant", "cloud-production", "192.0.2.1", "fw-1", "adm-sys")
    session.commit()
    with owner_engine.connect() as c:
        a = c.execute(text("SELECT asset_type, hostname FROM assets WHERE id = :a"), {"a": src.asset_id}).one()
        n = c.execute(text("SELECT count(*) FROM audit_records WHERE action = 'syslog_source.add' "
                           "AND target_id = :i"), {"i": src.id}).scalar()
    assert tuple(a) == ("firewall", "fw-1") and n == 1
    for bad in (("cloud-production", "192.0.2.1"), ("cloud-production", "not-an-ip"), ("nope", "192.0.2.2")):
        with pytest.raises(AdminError):
            add_syslog_source(session, "Syslog Tenant", bad[0], bad[1], "fw-x", "adm-sys")
        session.rollback()
