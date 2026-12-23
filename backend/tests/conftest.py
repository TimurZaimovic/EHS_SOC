"""Test harness: a real PostgreSQL database, migrated as the schema owner, with the API
connecting as the non-owner ehs_app role so RLS is exercised exactly as in production.

Set EHS_TEST_DB_ADMIN_URL to a superuser connection, e.g.
  postgresql+psycopg://postgres@localhost/postgres
"""
import itertools
import os
import time
from dataclasses import dataclass
from pathlib import Path

import jwt
import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

ADMIN_URL = os.environ.get("EHS_TEST_DB_ADMIN_URL", "postgresql+psycopg://postgres@/postgres?host=/tmp")
DB_NAME = "ehs_test"
ISSUER = "https://idp.test/realms/ehs"
AUDIENCE = "ehs-api"

_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIVATE_PEM = _key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
PUBLIC_PEM = _key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()


ROLE_PASSWORD = os.environ.get("EHS_TEST_ROLE_PASSWORD", "ehs-test-only")


def _url(user: str, db: str, password: str | None = ROLE_PASSWORD) -> str:
    return make_url(ADMIN_URL).set(username=user, password=password, database=db).render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database():
    admin = create_engine(ADMIN_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE IF EXISTS {DB_NAME} WITH (FORCE)"))
        for role, extra in (("ehs_owner", ""), ("ehs_app", " NOBYPASSRLS NOSUPERUSER")):
            if not c.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).first():
                c.execute(text(f"CREATE ROLE {role} LOGIN{extra}"))
            c.execute(text(f"ALTER ROLE {role} PASSWORD '{ROLE_PASSWORD}'"))
        c.execute(text(f"CREATE DATABASE {DB_NAME} OWNER ehs_owner"))
    admin.dispose()
    su = create_engine(make_url(ADMIN_URL).set(database=DB_NAME), isolation_level="AUTOCOMMIT")
    with su.connect() as c:
        c.execute(text("ALTER SCHEMA public OWNER TO ehs_owner"))
        c.execute(text("CREATE EXTENSION IF NOT EXISTS pgcrypto"))
    su.dispose()

    owner_url = _url("ehs_owner", DB_NAME)
    os.environ["EHS_MIGRATION_DATABASE_URL"] = owner_url
    cfg = Config(str(Path(__file__).parents[1] / "alembic.ini"))
    cfg.set_main_option("script_location", str(Path(__file__).parents[1] / "alembic"))
    command.upgrade(cfg, "head")

    os.environ.update({
        "EHS_DATABASE_URL": _url("ehs_app", DB_NAME),
        "EHS_OIDC_ISSUER": ISSUER,
        "EHS_OIDC_AUDIENCE": AUDIENCE,
        "EHS_OIDC_STATIC_PUBLIC_KEY_PEM": PUBLIC_PEM,
        "EHS_KITSUNE_PROVIDER": "mock",
        # Queue every stored event and don't group, so tests see one queue item per event.
        # test_kitsune_claude.py sets the production values explicitly where it tests them.
        "EHS_KITSUNE_MIN_SEVERITY": "low",
        "EHS_KITSUNE_GROUP_WINDOW_MINUTES": "0",
    })
    from app.config import get_settings
    from app.db import get_engine
    get_settings.cache_clear()
    get_engine.cache_clear()
    yield {"owner_url": owner_url, "app_url": os.environ["EHS_DATABASE_URL"]}
    get_engine().dispose()


@pytest.fixture(scope="session")
def owner_engine(database):
    eng = create_engine(database["owner_url"])
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def app_engine(database):
    eng = create_engine(database["app_url"])
    yield eng
    eng.dispose()


def make_token(sub: str, *, mfa: bool = True, expires_in: int = 300, issuer: str = ISSUER,
               audience: str = AUDIENCE, key: bytes = PRIVATE_PEM) -> str:
    now = int(time.time())
    claims = {"iss": issuer, "sub": sub, "aud": audience, "iat": now, "exp": now + expires_in,
              "email": f"{sub}@test", "amr": ["pwd", "otp"] if mfa else ["pwd"]}
    return jwt.encode(claims, key, algorithm="RS256")


def auth(sub: str, tenant: str | None = None, **kw) -> dict:
    h = {"Authorization": f"Bearer {make_token(sub, **kw)}"}
    if tenant:
        h["X-EHS-Tenant"] = tenant
    return h


@dataclass
class World:
    tenant_a: str
    tenant_b: str
    site_a: str
    site_b: str
    asset_a: str
    asset_b: str
    event_a: str
    event_b: str


IDS = {
    "tenant_a": "01JTENANTAAAAAAAAAAAAAAAAA", "tenant_b": "01JTENANTBBBBBBBBBBBBBBBBB",
    "site_a": "01JSITEAAAAAAAAAAAAAAAAAAA", "site_b": "01JSITEBBBBBBBBBBBBBBBBBBB",
    "asset_a": "01JASSETAAAAAAAAAAAAAAAAAA", "asset_b": "01JASSETBBBBBBBBBBBBBBBBBB",
    "event_a": "01JEVENTAAAAAAAAAAAAAAAAAA", "event_b": "01JEVENTBBBBBBBBBBBBBBBBBB",
    "agent_a": "01JAGENTAAAAAAAAAAAAAAAAAA",
}
USERS = {  # subject -> (user id, platform_role, [(tenant, role)])
    "alice-admin-a": ("01JUSERALICEAAAAAAAAAAAAAA", None, [("tenant_a", "tenant_admin")]),
    "bob-admin-b": ("01JUSERBOBBBBBBBBBBBBBBBBB", None, [("tenant_b", "tenant_admin")]),
    "vera-viewer-a": ("01JUSERVERAAAAAAAAAAAAAAAA", None, [("tenant_a", "tenant_viewer")]),
    "sam-analyst-a": ("01JUSERSAMAAAAAAAAAAAAAAAA", None, [("tenant_a", "ehs_soc_analyst")]),
    "max-manager-ab": ("01JUSERMAXABABABABABABABAB", None, [("tenant_a", "ehs_soc_manager"),
                                                             ("tenant_b", "ehs_soc_manager")]),
    "pat-platform": ("01JUSERPATPPPPPPPPPPPPPPPP", "platform_super_admin", []),
    "nina-nobody": ("01JUSERNINANNNNNNNNNNNNNNN", None, []),
    "gina-new": ("01JUSERGINAGGGGGGGGGGGGGGG", None, []),   # receives a tenant in the platform test
}


@pytest.fixture(scope="session")
def world(owner_engine) -> World:
    i = IDS
    with owner_engine.begin() as c:
        for key, name in (("tenant_a", "Hospital Alpha"), ("tenant_b", "Clinic Beta")):
            c.execute(text("INSERT INTO tenants (id, name, hosting_mode, service_mode) "
                           "VALUES (:id, :n, 'ehs_hosted', 'managed_soc')"), {"id": i[key], "n": name})
        for t, s in (("tenant_a", "site_a"), ("tenant_b", "site_b")):
            c.execute(text("INSERT INTO sites (id, tenant_id, name) VALUES (:id, :t, 'HQ')"),
                      {"id": i[s], "t": i[t]})
        for t, s, a, h in (("tenant_a", "site_a", "asset_a", "alpha-dc01"), ("tenant_b", "site_b", "asset_b", "beta-dc01")):
            c.execute(text("INSERT INTO assets (id, tenant_id, site_id, asset_type, hostname) "
                           "VALUES (:id, :t, :s, 'server', :h)"), {"id": i[a], "t": i[t], "s": i[s], "h": h})
        c.execute(text("INSERT INTO agents (id, tenant_id, site_id, asset_id, engine_instance, engine_agent_id) "
                       "VALUES (:id, :t, :s, :a, 'ehs-soc-01', '001')"),
                  {"id": i["agent_a"], "t": i["tenant_a"], "s": i["site_a"], "a": i["asset_a"]})
        for t, s, a, e in (("tenant_a", "site_a", "asset_a", "event_a"), ("tenant_b", "site_b", "asset_b", "event_b")):
            c.execute(text(
                "INSERT INTO security_events (event_id, tenant_id, site_id, asset_id, source_type, source_id, "
                "event_time, category, severity, raw_reference, dedup_key, title) VALUES "
                "(:e, :t, :s, :a, 'wazuh', 'ehs-soc-01', now(), 'authentication', 'high', 'ref', :e, 'secret-of-' || :t)"),
                {"e": i[e], "t": i[t], "s": i[s], "a": i[a]})
        for sub, (uid, prole, mships) in USERS.items():
            c.execute(text("INSERT INTO users (id, issuer, subject, platform_role) VALUES (:id, :iss, :sub, :pr)"),
                      {"id": uid, "iss": ISSUER, "sub": sub, "pr": prole})
            for n, (tkey, role) in enumerate(mships):
                c.execute(text("INSERT INTO memberships (id, user_id, tenant_id, role) VALUES (:id, :u, :t, :r)"),
                          {"id": uid[:-2] + f"M{n}", "u": uid, "t": i[tkey], "r": role})
    return World(**{k: v for k, v in i.items() if k != "agent_a"})


_AGENT_IDS = itertools.count(101)  # Wazuh never reuses ids within a manager; neither do we.


class FakeRegistry:
    instance_name = "ehs-soc-01"
    manager_address = "ehs-soc-01.test"

    def __init__(self):
        self.calls = []
        self.fail = False

    def register_agent(self, name, group):
        from app.integrations.wazuh.client import RegisteredAgent, WazuhError
        if self.fail:
            raise WazuhError("down")
        n = next(_AGENT_IDS)
        self.calls.append((name, group))
        return RegisteredAgent(engine_agent_id=f"{n:03d}", client_key=f"KEY-{n}")

    def remove_agent(self, engine_agent_id):
        pass


@pytest.fixture
def registry():
    return FakeRegistry()


@pytest.fixture
def client(world, registry):
    from fastapi.testclient import TestClient

    from app.api.enrollment_routes import get_registry
    from app.main import app
    app.dependency_overrides[get_registry] = lambda: registry
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
