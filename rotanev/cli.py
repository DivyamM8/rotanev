import getpass
import json
from pathlib import Path

import click
from sqlalchemy import select

from .extensions import db
from .models import INTEGRITY_INTACT, ROLE_ADMIN, Case, Evidence, User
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

    @app.cli.command("checkpoint")
    @click.argument("outdir", type=click.Path(file_okay=False, path_type=Path))
    def checkpoint_cmd(outdir: Path):
        """Write signed checkpoints of every custody chain (system and each case) to OUTDIR.

        Run it on a schedule and keep the files off this server: a later
        rewrite of the log, even one that recomputes every hash, will no
        longer match them.
        """
        from .services import checkpoint, signing

        outdir.mkdir(parents=True, exist_ok=True)
        cases = db.session.scalars(select(Case).order_by(Case.id)).all()
        for case in [None, *cases]:
            document = checkpoint.issue(case)
            db.session.commit()
            target = outdir / checkpoint.filename(document)
            target.write_text(signing.dumps(document), encoding="utf-8")
            signed = document["signed"]
            click.echo(f"{signed['case_number'] or 'system':12} {signed['event_count']:5} events  "
                       f"head {signed['head_hash'][:16]}  -> {target}")

    @app.cli.command("verify-checkpoint")
    @click.argument("file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
    def verify_checkpoint_cmd(file: Path):
        """Check a signed checkpoint against the live custody log. Exits 1 on any mismatch."""
        from . import keys
        from .services import checkpoint

        try:
            document = json.loads(file.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise click.ClickException(f"not a JSON file: {exc}")
        ok, reason = keys.verify(document)
        click.echo(f"{'OK  ' if ok else 'FAIL'} signature: {reason}")
        if not ok:
            raise SystemExit(1)
        checks = checkpoint.compare(document["signed"])
        for check in checks:
            click.echo(f"{'OK  ' if check.ok else 'FAIL'} {check.name}: {check.detail}")
        failed = not all(c.ok for c in checks)
        click.echo("CHECKPOINT MATCHES" if not failed else "LOG DOES NOT MATCH THE CHECKPOINT")
        if failed:
            raise SystemExit(1)

    @app.cli.command("export-case")
    @click.argument("case_number")
    @click.argument("outdir", type=click.Path(file_okay=False, path_type=Path))
    def export_case_cmd(case_number: str, outdir: Path):
        """Write the signed export package of a case to OUTDIR."""
        import shutil

        from .export import build

        case = db.session.scalar(select(Case).where(Case.case_number == case_number))
        if case is None:
            raise click.ClickException(f"No case '{case_number}'.")
        outdir.mkdir(parents=True, exist_ok=True)
        package = build(case)
        db.session.commit()
        target = outdir / package.filename
        shutil.move(package.path, target)
        click.echo(f"{target}  {package.size} bytes, {package.file_count} files")
        click.echo(f"SHA-256 {package.sha256}")
        if package.integrity_failures or not package.chain_valid:
            click.echo(f"WARNING: {package.integrity_failures} integrity failure(s), custody chain "
                       f"{'intact' if package.chain_valid else 'BROKEN'}")
            raise SystemExit(1)

    @app.cli.command("rotate-signing-key")
    @click.option("--compromised", is_flag=True,
                  help="The current key leaked: revoke it, so its signatures are no longer trusted.")
    @click.option("--reason", default="", help="Recorded with the retired key and in the audit log.")
    def rotate_signing_key_cmd(compromised: bool, reason: str):
        """Replace the signing key. Signatures by the old key keep verifying (unless --compromised)."""
        from . import keys
        from .services import custody

        if compromised and not reason:
            raise click.ClickException("Give a --reason when revoking a compromised key.")
        old_fp, new_fp = keys.rotate(compromised=compromised, reason=reason)
        custody.log_event("SIGNING_KEY_ROTATED", actor="system", details={
            "old_key": old_fp, "new_key": new_fp, "compromised": compromised, "reason": reason})
        db.session.commit()
        click.echo(f"old key {old_fp}  {'REVOKED' if compromised else 'retired'}")
        click.echo(f"new key {new_fp}")
        click.echo("Send the new public key (Signing key page) to anyone who verifies Rotanev signatures.")

    @app.cli.command("revoke-signing-key")
    @click.argument("fingerprint")
    @click.option("--reason", required=True, help="Why the key is no longer trusted.")
    def revoke_signing_key_cmd(fingerprint: str, reason: str):
        """Mark a retired key as compromised: its signatures stop verifying.

        To revoke the current key, use rotate-signing-key --compromised.
        """
        from . import keys
        from .services import custody

        fingerprint = fingerprint.strip().lower()
        if fingerprint == keys.fingerprint():
            raise click.ClickException("That is the current key: use rotate-signing-key --compromised.")
        try:
            keys.revoke(fingerprint, reason)
        except KeyError:
            raise click.ClickException("No retired key has that fingerprint (give all 64 hex digits).")
        custody.log_event("SIGNING_KEY_REVOKED", actor="system", details={"key": fingerprint, "reason": reason})
        db.session.commit()
        click.echo(f"key {fingerprint} revoked")
