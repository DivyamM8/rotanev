"""The instance signing key and the keys it replaced.

Rotating the key moves the outgoing public key into a list of retired keys
(retired_signing_keys.json, next to the key file). Signatures made with a
retired key still verify, and say so. A key retired or later marked as
compromised is revoked: its signatures are reported as untrustworthy.

The key file is re-read when it changes on disk, so a rotation done with
the CLI takes effect in the running app without a restart.
"""
import json
import os
from pathlib import Path

from flask import Flask, current_app

from .services import signing
from .utils import utcnow

RETIRED_FILE = "retired_signing_keys.json"


def init_app(app: Flask) -> None:
    _load(app)


def _load(app: Flask) -> None:
    path = Path(app.config["SIGNING_KEY_FILE"])
    key = signing.load_or_create_key(path)
    app.extensions["signing_key"] = key
    app.extensions["signing_fingerprint"] = signing.fingerprint(key.public_key())
    app.extensions["signing_key_mtime"] = path.stat().st_mtime_ns


def _key():
    app = current_app._get_current_object()
    path = Path(app.config["SIGNING_KEY_FILE"])
    try:
        changed = path.stat().st_mtime_ns != app.extensions["signing_key_mtime"]
    except FileNotFoundError:
        changed = False  # keep signing with the key in memory; never invent one mid-request
    if changed:
        _load(app)
    return app.extensions["signing_key"]


def sign(payload: dict) -> dict:
    return signing.sign(_key(), payload)


def fingerprint() -> str:
    _key()
    return current_app.extensions["signing_fingerprint"]


def public_pem() -> str:
    return signing.public_pem(_key().public_key())


# --- retired keys -----------------------------------------------------------

def _retired_path() -> Path:
    return Path(current_app.config["SIGNING_KEY_FILE"]).with_name(RETIRED_FILE)


def retired_keys() -> list[dict]:
    """[{fingerprint, public_pem, retired_at, compromised, reason, revoked_at?}], oldest first."""
    path = _retired_path()
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def _save_retired(entries: list[dict]) -> None:
    path = _retired_path()
    tmp = path.with_name(f".{path.name}.{os.getpid()}.new")
    tmp.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def retired_key(fp: str) -> dict | None:
    return next((k for k in retired_keys() if k["fingerprint"] == fp), None)


def rotate(*, compromised: bool = False, reason: str = "") -> tuple[str, str]:
    """Replace the signing key. Returns (old fingerprint, new fingerprint).
    The caller logs the rotation."""
    old = _key()
    old_fp = signing.fingerprint(old.public_key())
    now = utcnow().isoformat(timespec="seconds")
    entries = [k for k in retired_keys() if k["fingerprint"] != old_fp]
    entries.append({
        "fingerprint": old_fp, "public_pem": signing.public_pem(old.public_key()),
        "retired_at": now, "compromised": compromised, "reason": reason,
        **({"revoked_at": now} if compromised else {}),
    })
    # Record the old public key first: if anything fails after this, its
    # signatures still verify, and the current key is untouched.
    _save_retired(entries)
    signing.write_new_key(current_app.config["SIGNING_KEY_FILE"])
    _load(current_app._get_current_object())
    return old_fp, current_app.extensions["signing_fingerprint"]


def revoke(fp: str, reason: str = "") -> dict:
    """Mark a retired key as compromised. The current key must be rotated first."""
    entries = retired_keys()
    entry = next((k for k in entries if k["fingerprint"] == fp), None)
    if entry is None:
        raise KeyError(fp)
    entry["compromised"] = True
    entry["revoked_at"] = utcnow().isoformat(timespec="seconds")
    if reason:
        entry["reason"] = reason
    _save_retired(entries)
    return entry


# --- verification -----------------------------------------------------------

def verify(document: dict) -> tuple[bool, str]:
    """Check a signature against the current key or a retired one."""
    current = _key().public_key()
    fp = document.get("key_fingerprint") if isinstance(document, dict) else None
    if fp == signing.fingerprint(current):
        ok, reason = signing.verify(document, current)
        return ok, f"valid, made with this instance's current key {fp[:16]}…" if ok else reason
    entry = retired_key(fp) if isinstance(fp, str) else None
    if entry is None:
        return signing.verify(document, current)  # reports the mismatch or malformation
    ok, reason = signing.verify(document, signing.load_public_pem(entry["public_pem"]))
    if not ok:
        return ok, reason
    if entry.get("compromised"):
        return False, (f"signed with key {fp[:16]}…, which was revoked as compromised on "
                       f"{entry.get('revoked_at', entry['retired_at'])[:10]}: do not trust this signature")
    return True, f"valid, made with this instance's previous key {fp[:16]}… (retired {entry['retired_at'][:10]})"
