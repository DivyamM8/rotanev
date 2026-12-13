"""Database schema management.

The schema is versioned with Alembic (via Flask-Migrate); migration scripts
live in rotanev/migrations so they ship inside the package and the container.
The app upgrades the database to the latest revision on startup, which is
safe because Rotanev runs as a single process.
"""
from pathlib import Path

from flask import Flask
from flask_migrate import stamp, upgrade
from sqlalchemy import inspect

from .extensions import db

MIGRATIONS_DIR = str(Path(__file__).parent / "migrations")

# The schema as it was before migrations were introduced. Databases created
# by older versions (tables present, no alembic_version) are stamped with it.
BASELINE_REVISION = "0001"


def upgrade_database(app: Flask) -> None:
    with app.app_context():
        tables = set(inspect(db.engine).get_table_names())
        if "users" in tables and "alembic_version" not in tables:
            stamp(directory=MIGRATIONS_DIR, revision=BASELINE_REVISION)
        upgrade(directory=MIGRATIONS_DIR)
