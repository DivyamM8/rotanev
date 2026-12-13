import getpass

import click
from sqlalchemy import select

from .extensions import db
from .models import INTEGRITY_INTACT, ROLE_ADMIN, Evidence, User
from .security import password_problem


def register_cli(app):
    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--full-name", prompt=True)
    def create_admin(username: str, full_name: str):
        """Create an administrator account (first-run setup)."""
        username = username.strip().lower()
        if db.session.scalar(select(User).where(User.username == username)):
            raise click.ClickException(f"User '{username}' already exists.")
        password = getpass.getpass("Password: ")
        if problem := password_problem(password, username):
            raise click.ClickException(problem)
        if password != getpass.getpass("Confirm password: "):
            raise click.ClickException("Passwords do not match.")
        user = User(username=username, full_name=full_name.strip(), role=ROLE_ADMIN)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo(f"Administrator '{username}' created.")

    @app.cli.command("verify-all")
    def verify_all():
        """Re-hash every evidence file (for scheduled integrity sweeps, e.g. cron).

        Exits with status 1 if any item fails, so schedulers can alert on it.
        """
        from .processing import verify_integrity

        items = db.session.scalars(select(Evidence).order_by(Evidence.case_id, Evidence.sequence)).all()
        failures = 0
        for item in items:
            status = verify_integrity(item, None)
            db.session.commit()
            ok = status == INTEGRITY_INTACT
            failures += not ok
            click.echo(f"{'OK  ' if ok else 'FAIL'} {item.case.case_number} {item.label} {status:9} {item.original_filename}")
        click.echo(f"{len(items)} items checked, {failures} failed.")
        if failures:
            raise SystemExit(1)
