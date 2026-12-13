import sqlite3

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from flask import Flask
from flask_migrate import upgrade

from rotanev import create_app
from rotanev.dbsetup import BASELINE_REVISION, MIGRATIONS_DIR
from rotanev.extensions import db, migrate
from rotanev.models import User


def test_migrations_match_models(app):
    """A model change without a matching migration fails here."""
    with app.app_context():
        with db.engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn), db.metadata)
    assert diff == [], f"models and migrations differ, run `flask db migrate`: {diff}"


def test_database_without_version_table_is_adopted(tmp_path):
    """Databases created before migrations existed are stamped, not recreated."""
    data = tmp_path / "data"
    data.mkdir()
    path = data / "rotanev.db"
    # Rebuild the pre-migration schema: baseline tables, no alembic_version.
    legacy = Flask("legacy")
    legacy.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{path}"
    db.init_app(legacy)
    migrate.init_app(legacy, db, directory=MIGRATIONS_DIR)
    with legacy.app_context():
        upgrade(directory=MIGRATIONS_DIR, revision=BASELINE_REVISION)
        db.engine.dispose()
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE alembic_version")
        conn.execute("INSERT INTO users (username, full_name, password_hash, role, active, created_at) "
                     "VALUES ('legacy', 'Legacy', 'x', 'admin', 1, '2026-01-01 00:00:00')")

    app = create_app(data_dir=data, TESTING=True)
    with app.app_context():
        assert db.session.scalar(db.select(User.username)) == "legacy"
        db.engine.dispose()
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchone() is not None
