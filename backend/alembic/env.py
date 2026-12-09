"""Alembic environment. Migrations run as the schema owner (EHS_MIGRATION_DATABASE_URL),
never as the application role."""
import os

from alembic import context
from sqlalchemy import create_engine

url = os.environ.get("EHS_MIGRATION_DATABASE_URL") or context.config.get_main_option("sqlalchemy.url")
if not url:
    raise RuntimeError("Set EHS_MIGRATION_DATABASE_URL to the schema-owner connection string")


def run_migrations_online() -> None:
    engine = create_engine(url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=None, transaction_per_migration=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    context.configure(url=url, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    run_migrations_online()
