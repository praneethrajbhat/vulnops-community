import asyncio
from logging.config import fileConfig

from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy import create_engine

from alembic import context

# Import our configuration and models
from app.config import get_settings
from app.models.base import Base
# Ensure all models are imported so Alembic can see them
import app.models

settings = get_settings()

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

# Databases migrations may target without explicit confirmation.
# Any other database (including production "vulnops") requires
# ALEMBIC_TARGET_ALLOW=<database name> in the environment.
_ALLOWED_DATABASES = {"vulnops_dev", "vulnops_test", "vulnops_migtest"}


def get_url():
    """Return DATABASE_URL after checking the target database is allowed.

    alembic.ini intentionally carries no URL; DATABASE_URL must be set.
    """
    import os
    from sqlalchemy.engine import make_url

    url = settings.DATABASE_URL
    if not url:
        raise RuntimeError("DATABASE_URL is not set; alembic.ini has no URL by design.")
    database = make_url(url).database
    confirmed = os.environ.get("ALEMBIC_TARGET_ALLOW", "")
    if database not in _ALLOWED_DATABASES and database != confirmed:
        raise RuntimeError(
            f"Refusing to run migrations against database {database!r}. "
            f"Set ALEMBIC_TARGET_ALLOW={database} to confirm this target explicitly."
        )
    return url

def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()

def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    configuration = config.get_section(config.config_ini_section)
    configuration["sqlalchemy.url"] = get_url()

    connectable = create_engine(
        get_url(),
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata
        )

        with context.begin_transaction():
            context.run_migrations()

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
