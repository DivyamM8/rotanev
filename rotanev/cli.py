import getpass

import click
from sqlalchemy import select

from .extensions import db
from .models import ROLE_ADMIN, User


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
        if len(password) < 8:
            raise click.ClickException("Password must be at least 8 characters.")
        if password != getpass.getpass("Confirm password: "):
            raise click.ClickException("Passwords do not match.")
        user = User(username=username, full_name=full_name.strip(), role=ROLE_ADMIN)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo(f"Administrator '{username}' created.")
