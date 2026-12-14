"""Operator commands for setting up a deployment (pilot and on-premise installs).

    python -m app.admin create-tenant "EHS Group" --hosting-mode ehs_hosted --service-mode managed_soc
    python -m app.admin create-site "EHS Group" cloud-production --timezone Europe/Sarajevo
    python -m app.admin platform-admin someone@example.org
    python -m app.admin grant someone@example.org "EHS Group" tenant_admin
    python -m app.admin import-wazuh-agents "EHS Group" --map ehs-internal-pilot=pilot \
        --map cloud-production=cloud-production --manager-site pilot [--dry-run]
    python -m app.admin add-syslog-source "EHS Group" cloud-production 192.168.189.1 --name BERGFireB1

They connect as ehs_app like the API, so RLS applies, and every change writes an audit
record (actor "system" / "admin-cli"). A user must have signed in to the portal once
before they can be given a role: the platform never creates identities itself.
"""
import argparse
import ipaddress
import sys
from dataclasses import dataclass

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.db import make_session, set_db_context
from app.integrations.wazuh.client import WazuhAgentInfo, WazuhApiClient
from app.models import Agent, Asset, KitsuneSchedule, Membership, Site, SyslogSource, Tenant, User

ACTOR = "admin-cli"
DEFAULT_KITSUNE_WINDOWS = [
    {"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "12:00"},
    {"days": [0, 1, 2, 3, 4], "start": "13:00", "end": "17:00"},
]
MANAGER_ID = "000"


class AdminError(Exception):
    pass


def _tenant(session: Session, name: str) -> Tenant:
    set_db_context(session, platform=True)
    t = session.scalar(select(Tenant).where(Tenant.name == name))
    if t is None:
        raise AdminError(f"unknown tenant: {name}")
    return t


def _user(session: Session, email: str) -> User:
    users = session.scalars(select(User).where(User.email == email)).all()
    if not users:
        raise AdminError(f"no user with e-mail {email}: they must sign in to the portal once first")
    if len(users) > 1:
        raise AdminError(f"more than one identity uses {email}; resolve this in Keycloak first")
    return users[0]


def create_tenant(session: Session, name: str, hosting_mode: str, service_mode: str) -> Tenant:
    set_db_context(session, platform=True)
    tenant = Tenant(name=name, hosting_mode=hosting_mode, service_mode=service_mode)
    session.add(tenant)
    try:
        session.flush()
    except IntegrityError:
        raise AdminError(f"tenant already exists: {name}") from None
    audit.record(session, tenant_id=None, actor_type="system", actor_id=ACTOR, action="tenant.create",
                 target_type="tenant", target_id=tenant.id,
                 details={"name": name, "service_mode": service_mode})
    set_db_context(session, tenant_id=tenant.id)
    session.add(KitsuneSchedule(tenant_id=tenant.id, windows=DEFAULT_KITSUNE_WINDOWS))
    session.flush()
    audit.record(session, tenant_id=tenant.id, actor_type="system", actor_id=ACTOR,
                 action="tenant.provisioned", target_type="tenant", target_id=tenant.id)
    return tenant


def create_site(session: Session, tenant_name: str, site_name: str, timezone: str) -> Site:
    tenant = _tenant(session, tenant_name)
    set_db_context(session, tenant_id=tenant.id)
    site = Site(tenant_id=tenant.id, name=site_name, timezone=timezone)
    session.add(site)
    try:
        session.flush()
    except IntegrityError:
        raise AdminError(f"site already exists: {site_name}") from None
    audit.record(session, tenant_id=tenant.id, actor_type="system", actor_id=ACTOR, action="site.create",
                 target_type="site", target_id=site.id, details={"name": site_name, "timezone": timezone})
    return site


def make_platform_admin(session: Session, email: str) -> User:
    set_db_context(session, platform=True)
    user = _user(session, email)
    user.platform_role = "platform_super_admin"
    session.flush()
    audit.record(session, tenant_id=None, actor_type="system", actor_id=ACTOR,
                 action="user.platform_role_granted", target_type="user", target_id=user.id,
                 details={"role": "platform_super_admin"})
    return user


def grant_role(session: Session, email: str, tenant_name: str, role: str) -> Membership:
    tenant = _tenant(session, tenant_name)
    user = _user(session, email)
    set_db_context(session, platform=True)
    m = Membership(user_id=user.id, tenant_id=tenant.id, role=role)
    session.add(m)
    try:
        session.flush()
    except IntegrityError:
        raise AdminError(f"{email} already has role {role} in {tenant_name}, or the role is unknown") from None
    set_db_context(session, tenant_id=tenant.id)
    audit.record(session, tenant_id=tenant.id, actor_type="system", actor_id=ACTOR,
                 action="membership.grant", target_type="user", target_id=user.id, details={"role": role})
    return m


@dataclass
class ImportResult:
    imported: list[str]
    skipped_existing: list[str]
    skipped_unmapped: list[str]


def import_wazuh_agents(session: Session, agents: list[WazuhAgentInfo], instance: str, tenant_name: str,
                        group_to_site: dict[str, str], manager_site: str | None,
                        dry_run: bool = False) -> ImportResult:
    """Record agents that were registered on the Wazuh manager outside the platform (pilot
    register-agent.sh), so their alerts are attributed to a tenant instead of quarantined.
    An agent's site comes from the first of its Wazuh groups that is mapped. The manager's
    own agent (000) is imported only if manager_site is given."""
    tenant = _tenant(session, tenant_name)
    set_db_context(session, tenant_id=tenant.id)
    sites = {s.name: s for s in session.scalars(select(Site).where(Site.tenant_id == tenant.id))}
    for name in [*group_to_site.values(), *([manager_site] if manager_site else [])]:
        if name not in sites:
            raise AdminError(f"unknown site in {tenant_name}: {name}")

    res = ImportResult([], [], [])
    for a in agents:
        label = f"{a.engine_agent_id} {a.name}"
        if a.engine_agent_id == MANAGER_ID:
            site_name = manager_site
        else:
            site_name = next((group_to_site[g] for g in a.groups if g in group_to_site), None)
        if site_name is None:
            res.skipped_unmapped.append(label)
            continue
        set_db_context(session)
        owner = session.execute(text("SELECT tenant_id FROM ehs_resolve_agent(:i, :a)"),
                                {"i": instance, "a": a.engine_agent_id}).first()
        if owner is not None:
            res.skipped_existing.append(label)
            continue
        res.imported.append(f"{label} -> {site_name}")
        if dry_run:
            continue
        set_db_context(session, tenant_id=tenant.id)
        site = sites[site_name]
        asset = Asset(tenant_id=tenant.id, site_id=site.id, asset_type="server", hostname=a.name,
                      os_name=a.os_name, os_version=a.os_version)
        session.add(asset)
        session.flush()
        agent = Agent(tenant_id=tenant.id, site_id=site.id, asset_id=asset.id, engine_instance=instance,
                      engine_agent_id=a.engine_agent_id, engine_version=a.version)
        session.add(agent)
        session.flush()
        audit.record(session, tenant_id=tenant.id, actor_type="system", actor_id=ACTOR,
                     action="agent.import", target_type="agent", target_id=agent.id,
                     details={"engine_instance": instance, "engine_agent_id": a.engine_agent_id,
                              "hostname": a.name, "site_id": site.id, "groups": a.groups})
    set_db_context(session)
    return res


def add_syslog_source(session: Session, tenant_name: str, site_name: str, source_ip: str, name: str,
                      instance: str, asset_type: str = "firewall") -> SyslogSource:
    """Attribute syslog that a device sends to the Wazuh manager to the device's own tenant and
    site (Wazuh files it under the manager's agent 000). Creates an asset for the device."""
    try:
        ip = str(ipaddress.ip_address(source_ip))
    except ValueError:
        raise AdminError(f"not an IP address: {source_ip}") from None
    tenant = _tenant(session, tenant_name)
    set_db_context(session, tenant_id=tenant.id)
    site = session.scalar(select(Site).where(Site.tenant_id == tenant.id, Site.name == site_name))
    if site is None:
        raise AdminError(f"unknown site in {tenant_name}: {site_name}")
    set_db_context(session)
    taken = session.execute(text("SELECT tenant_id FROM ehs_resolve_syslog_source(:i, cast(:ip as inet))"),
                            {"i": instance, "ip": ip}).first()
    if taken is not None:
        raise AdminError(f"{ip} on {instance} is already a syslog source")
    set_db_context(session, tenant_id=tenant.id)
    asset = Asset(tenant_id=tenant.id, site_id=site.id, asset_type=asset_type, hostname=name)
    session.add(asset)
    session.flush()
    src = SyslogSource(tenant_id=tenant.id, site_id=site.id, asset_id=asset.id,
                       engine_instance=instance, source_ip=ip)
    session.add(src)
    session.flush()
    audit.record(session, tenant_id=tenant.id, actor_type="system", actor_id=ACTOR,
                 action="syslog_source.add", target_type="syslog_source", target_id=src.id,
                 details={"engine_instance": instance, "source_ip": ip, "name": name,
                          "site_id": site.id, "asset_id": asset.id})
    set_db_context(session)
    return src


def _parse_map(values: list[str]) -> dict[str, str]:
    out = {}
    for v in values:
        group, sep, site = v.partition("=")
        if not sep or not group or not site:
            raise AdminError(f"--map needs GROUP=SITE, got: {v}")
        out[group] = site
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.admin")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-tenant")
    c.add_argument("name")
    c.add_argument("--hosting-mode", required=True, choices=["ehs_hosted", "on_premise"])
    c.add_argument("--service-mode", required=True, choices=["managed_soc", "customer_managed", "hybrid"])
    c = sub.add_parser("create-site")
    c.add_argument("tenant")
    c.add_argument("name")
    c.add_argument("--timezone", default="Europe/Sarajevo")
    c = sub.add_parser("platform-admin")
    c.add_argument("email")
    c = sub.add_parser("grant")
    c.add_argument("email")
    c.add_argument("tenant")
    c.add_argument("role")
    c = sub.add_parser("import-wazuh-agents")
    c.add_argument("tenant")
    c.add_argument("--map", action="append", default=[], metavar="GROUP=SITE")
    c.add_argument("--manager-site", help="import the manager's own agent 000 into this site")
    c.add_argument("--dry-run", action="store_true")
    c = sub.add_parser("add-syslog-source")
    c.add_argument("tenant")
    c.add_argument("site")
    c.add_argument("ip", help="the address the device sends syslog from")
    c.add_argument("--name", required=True, help="device name, e.g. the firewall's hostname")
    c.add_argument("--asset-type", default="firewall", choices=["firewall", "server", "sensor", "service"])
    args = p.parse_args(argv)

    session = make_session()
    try:
        if args.cmd == "create-tenant":
            t = create_tenant(session, args.name, args.hosting_mode, args.service_mode)
            print(f"tenant {t.name} id={t.id}")
        elif args.cmd == "create-site":
            s = create_site(session, args.tenant, args.name, args.timezone)
            print(f"site {s.name} id={s.id}")
        elif args.cmd == "platform-admin":
            u = make_platform_admin(session, args.email)
            print(f"user {u.email} is now platform_super_admin")
        elif args.cmd == "grant":
            grant_role(session, args.email, args.tenant, args.role)
            print(f"{args.email}: {args.role} in {args.tenant}")
        elif args.cmd == "import-wazuh-agents":
            settings = get_settings()
            agents = WazuhApiClient(settings).list_agents()
            r = import_wazuh_agents(session, agents, settings.wazuh_instance_name, args.tenant,
                                    _parse_map(args.map), args.manager_site, args.dry_run)
            for line in r.imported:
                print(("would import " if args.dry_run else "imported ") + line)
            for line in r.skipped_existing:
                print("already known " + line)
            for line in r.skipped_unmapped:
                print("not mapped    " + line)
        elif args.cmd == "add-syslog-source":
            src = add_syslog_source(session, args.tenant, args.site, args.ip, args.name,
                                    get_settings().wazuh_instance_name, args.asset_type)
            print(f"syslog source {args.ip} ({args.name}) -> {args.tenant}/{args.site} id={src.id}")
        if getattr(args, "dry_run", False):
            session.rollback()
        else:
            session.commit()
        return 0
    except AdminError as exc:
        session.rollback()
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        session.close()


if __name__ == "__main__":
    sys.exit(main())
