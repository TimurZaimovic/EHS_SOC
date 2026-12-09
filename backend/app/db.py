"""Database engine and per-transaction tenant context.

The API connects as ehs_app (not the table owner), so PostgreSQL RLS applies to every
query. The context values are set with set_config(..., is_local => true): they last
for the current transaction only and cannot leak to the next request on a pooled
connection.
"""
from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings


@lru_cache
def get_engine() -> Engine:
    return create_engine(get_settings().database_url, pool_pre_ping=True)


def make_session() -> Session:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)()


def get_session() -> Iterator[Session]:
    session = make_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def set_db_context(
    session: Session,
    *,
    user_id: str | None = None,
    tenant_id: str | None = None,
    platform: bool = False,
) -> None:
    session.execute(
        text(
            "SELECT set_config('app.user_id', :u, true),"
            "       set_config('app.tenant_id', :t, true),"
            "       set_config('app.platform', :p, true)"
        ),
        {"u": user_id or "", "t": tenant_id or "", "p": "on" if platform else ""},
    )
