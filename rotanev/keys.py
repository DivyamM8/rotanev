"""The instance signing key, as used inside a request or CLI command."""
from flask import Flask, current_app

from .services import signing


def init_app(app: Flask) -> None:
    key = signing.load_or_create_key(app.config["SIGNING_KEY_FILE"])
    app.extensions["signing_key"] = key
    app.extensions["signing_fingerprint"] = signing.fingerprint(key.public_key())


def sign(payload: dict) -> dict:
    return signing.sign(current_app.extensions["signing_key"], payload)


def verify(document: dict) -> tuple[bool, str]:
    return signing.verify(document, current_app.extensions["signing_key"].public_key())


def fingerprint() -> str:
    return current_app.extensions["signing_fingerprint"]


def public_pem() -> str:
    return signing.public_pem(current_app.extensions["signing_key"].public_key())
